"""Carry derived Verifier Standard (VSTD) kinds into package obligations.

Terminology: American Standard Code for Information Interchange (ASCII);
command-line interface (CLI).

Admission and higher-tier selection use the same classification and consequence
mechanisms. A required role adds checks; it never casts an existing record into
a different typed subject. Unavailable discovery leaves selection unresolved,
not an empty successful denominator or evidence of absence of additional roles.
"""
from __future__ import annotations

import ast
from copy import deepcopy
from hashlib import sha256
import io
import os
from pathlib import Path
import re
import stat
import tokenize
import weakref
from typing import Any

from verifier.core.receipt import strict_json_loads
from verifier.domains.contracts import current_object_routes
from verifier.runtime import namespace_admission, namespace_manifest
from verifier.runtime import namespace_classification as classification
from verifier.runtime import namespace_consequences as consequences
from verifier.runtime import namespace_contracts as contracts
from verifier.runtime import namespace_discovery as discovery
from verifier.runtime import package_harness_applicability
from verifier.runtime.tier_zero_profile import value_digest



_RUNTIME_DOCUMENTARY_MARKER = "vstd-runtime-package-marker"
_EXPERIMENT_VERSION_MARKER = "vstd-vgsat-package-marker"
_EXPERIMENT_VERSION = "0.1.0"
_DOMAIN_ANNOTATION_MARKER_OWNERS = frozenset({
    "vstd-domain-contracts-package-marker", "vstd-domains-package-marker",
})
_DOMAIN_ANNOTATION_MARKER_KINDS = frozenset({
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "POLICY", "PROTOCOL", "ROBOT", "SENSOR", "TRANSACTION",
})
_ALL_ORIGINAL_NON_OBJECT_KINDS = frozenset({
    "ACTOR", "AGENT", "ARCH", "BENCH", "BOT", "COLLECTIVE", "DATA", "ENV",
    "EVENT", "GRAPH", "HARDWARE", "HARNESS", "HUMAN", "HYPER", "IDENTITY",
    "MODEL", "OWNER", "RECEIPT", "ROLE", "SIM", "SPACE", "TIME", "TOKEN",
    "TRAIN", "VERIFIER",
})
_DOCUMENTARY_MARKERS = {
    _EXPERIMENT_VERSION_MARKER: (
        "experiments/verifier_guided_sat/verifier_guided_sat/__init__.py",
        "sha256:4f73a45c0c5a5cc060d6d74c8d084083a4f388cefba0c62f2f83d7d12b90020e",
        "DATA",
        _DOMAIN_ANNOTATION_MARKER_KINDS | (_ALL_ORIGINAL_NON_OBJECT_KINDS - {"DATA"}),
    ),
    "vstd-domain-contracts-package-marker": (
        "src/verifier/domains/contracts/__init__.py",
        "sha256:5201c75f68b5075f6ed07013ba3a5c80882963a81749186d52ec93225cfb3c1b",
        "ARCH",
        _DOMAIN_ANNOTATION_MARKER_KINDS | (_ALL_ORIGINAL_NON_OBJECT_KINDS - {"ARCH"}),
    ),
    "vstd-domains-package-marker": (
        "src/verifier/domains/__init__.py",
        "sha256:0f16ca4601c54a788487ca80d26413c7fffc50fe7ff4250ba186f2ebc353d92f",
        "ARCH",
        _DOMAIN_ANNOTATION_MARKER_KINDS | (_ALL_ORIGINAL_NON_OBJECT_KINDS - {"ARCH"}),
    ),
    _RUNTIME_DOCUMENTARY_MARKER: (
        "src/verifier/runtime/__init__.py",
        "sha256:1fd57da519f3468c79be2f8e703c27d30b97270d08784c9aca72b926c262001c",
        "VERIFIER",
        _DOMAIN_ANNOTATION_MARKER_KINDS | (_ALL_ORIGINAL_NON_OBJECT_KINDS - {"VERIFIER"}),
    ),
    "vstd-scitt-native-package-marker": (
        "examples/scitt_native_interop/__init__.py",
        "sha256:a4097ffde98cd408c39e43284bea692ae7deef819e9fe5c09dac60f954a4d2a4",
        "ARCH",
        _DOMAIN_ANNOTATION_MARKER_KINDS | (_ALL_ORIGINAL_NON_OBJECT_KINDS - {"ARCH"}),
    ),
    "vstd-schema-package-marker": (
        "src/verifier/schemas/__init__.py",
        "sha256:246ad4978d8c0e335372a544b91022879c9801f247bb2df1c5cf3be2f835607e",
        "DATA",
        _DOMAIN_ANNOTATION_MARKER_KINDS | (_ALL_ORIGINAL_NON_OBJECT_KINDS - {"DATA"}),
    ),
}


def _documentary_package_marker_source_absence(
        row: dict[str, Any], kind: str, paths: set[str],
        context: dict[str, Any], verdict: Any) -> str | None:
    """Replay only explicitly registered, source-owned package marker bodies."""
    marker = _DOCUMENTARY_MARKERS.get(row["object_id"])
    if marker is None:
        return None
    path, source_digest, primary, kinds = marker
    experiment_marker = row["object_id"] == _EXPERIMENT_VERSION_MARKER
    expected_surfaces = {"file:" + path, "python:" + path + ":<module>"}
    if experiment_marker:
        expected_surfaces.update({
            "python-binding:" + path + ":EXPERIMENT_VERSION",
            "python-export:" + path + ":EXPERIMENT_VERSION",
        })
        if row["operands"] or row["specializations"] or len(row["surfaces"]) != 4:
            return None
    if (row["kind"] != primary or kind not in kinds or paths != {path}
            or set(row["surfaces"]) != expected_surfaces
            or context["files"].get(path) != source_digest
            or verdict.status != classification.refutation.UNKNOWN
            or verdict.code != "EMPTY_CENSUS" or verdict.receipt is None
            or verdict.receipt.get("status") != classification.refutation.CLOSURE_PASS
            or verdict.receipt.get("code") != classification.refutation.PASS_CODE):
        return None
    owner = row["object_id"]
    runtime_marker = owner == _RUNTIME_DOCUMENTARY_MARKER
    if runtime_marker and (row["operands"] or row["specializations"] or len(row["surfaces"]) != 2):
        return None
    domain_marker = owner in _DOMAIN_ANNOTATION_MARKER_OWNERS
    if runtime_marker:
        from verifier.runtime.package_original_kind_catalog_runtime import (
            RUNTIME_ORIGINAL_KIND_AUDITS as assignments,
        )
    elif domain_marker:
        from verifier.runtime.package_original_kind_catalog_domains import (
            DOMAIN_ORIGINAL_KIND_PROFILE as marker_profile,
        )
        assignments = marker_profile.assignments
    elif experiment_marker:
        from verifier.runtime.package_original_kind_catalog_experiments_hardware import (
            EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS as assignments,
        )
    elif owner == "vstd-scitt-native-package-marker":
        from verifier.runtime.package_original_kind_catalog_scripts_examples import (
            SCRIPT_EXAMPLE_PARTIAL_PROFILE as marker_profile,
        )
        assignments = marker_profile.assignments
    else:
        from verifier.runtime.package_original_kind_catalog_python_apps_public_cli import (
            PARTIAL_PROFILE as marker_profile,
        )
        assignments = marker_profile.assignments
    matching = [entry for entry in assignments if entry.object_id == owner]
    if (len(matching) != 1 or matching[0].expected_primary != primary
            or matching[0].expected_owned_paths != (path,)):
        return None
    root = context.get("root")
    if root is None:
        return None
    file = root / path
    try:
        if not file.is_file() or file.resolve() != file:
            return None
        raw = file.read_bytes()
        if "sha256:" + sha256(raw).hexdigest() != source_digest:
            return None
        if runtime_marker and kind in _DOMAIN_ANNOTATION_MARKER_KINDS - {"ACTUATOR", "MARKET"}:
            from verifier.runtime import package_semantic_review_admission as reviewed
            from verifier.runtime.namespace_consequences import compiled_classification_reason

            review = reviewed._REVIEWS[owner]
            if review.owned_paths != (path,) or kind not in review.refuted:
                return None
            ambient_path = reviewed._AMBIENT_PATH
            ambient = reviewed._read_source(root, ambient_path)
            if ambient is None or context["files"].get(ambient_path) != reviewed._bytes_digest(ambient):
                return None
            denominator = frozenset(p for entry in reviewed._REVIEWS.values() for p in entry.owned_paths)
            facts = reviewed._scan_source(path, raw, denominator)
            if facts.edges:
                return None
            ambient_facts = reviewed._scan_source(ambient_path, ambient, denominator)
            closure = reviewed._closure(review, {path: facts}, ambient_facts)
            if not reviewed._survives(kind, closure):
                return None
            checked = reviewed._explicit_decision(owner, review, kind, {path: {"path": path, "sha256": source_digest}})
            checked["reason"] = compiled_classification_reason(checked["status"], checked["reason"])
            if (checked != row["classification"][kind]
                    or reviewed._read_source(root, ambient_path) != ambient):
                return None
        tree = ast.parse(raw, filename=path)
        docstring = ast.get_docstring(tree, clean=False)
        if docstring is None or not docstring.strip():
            return None
        if experiment_marker:
            literal_exports = ast.parse(
                'from __future__ import annotations\n'
                '__all__ = ["EXPERIMENT_VERSION"]\n'
                f'EXPERIMENT_VERSION = "{_EXPERIMENT_VERSION}"\n'
            )
            if [ast.dump(node) for node in tree.body[1:]] != [
                    ast.dump(node) for node in literal_exports.body]:
                return None
        elif domain_marker:
            annotations = ast.parse("from __future__ import annotations").body[0]
            if len(tree.body) != 2 or ast.dump(tree.body[1]) != ast.dump(annotations):
                return None
        elif runtime_marker:
            # A fresh module uses the ordinary builtin names. Only the exact
            # empty export declaration may follow its docstring.
            empty_exports = ast.parse("__all__: list[str] = []").body[0]
            if len(tree.body) != 2 or ast.dump(tree.body[1]) != ast.dump(empty_exports):
                return None
        elif len(tree.body) != 1:
            return None
        audit = classification.effects.audit_closed_effects(
            root, (path,), expected_source_digests={path: source_digest},
        )
        if (audit.status != "CLOSED" or audit.blockers or audit.calls
                or audit.consequences or file.read_bytes() != raw):
            return None
        if domain_marker or experiment_marker:
            if len(audit.imports) != 1:
                return None
            imported, = audit.imports
            feature = tree.body[1]
            if (imported.path != path or imported.line != feature.lineno
                    or imported.column != feature.col_offset
                    or imported.module != "__future__" or imported.resolution != "STDLIB"
                    or imported.resolved_path is not None):
                return None
        elif audit.imports:
            return None
    except (OSError, SyntaxError, UnicodeError, ValueError):
        return None
    import_facts: dict[str, Any] = {}
    if experiment_marker:
        scope = "exact initializer and literal version export; no transitive experiment import authority"
        import_facts = {
            "module_bindings": ["__doc__", "annotations", "__all__", "EXPERIMENT_VERSION"],
            "declared_exports": ["EXPERIMENT_VERSION"],
            "literal_version": _EXPERIMENT_VERSION,
            "owned_standard_import": "__future__.annotations",
        }
    elif domain_marker:
        scope = "exact module docstring and standard annotations feature import; no subject-module import authority"
    elif runtime_marker:
        scope = "exact module docstring and empty builtin-annotated exports; no transitive import authority"
    else:
        scope = "exact nonempty module docstring; no transitive import authority"
    return value_digest({
        "object_id": row["object_id"],
        "kind": kind,
        "scope": scope,
        "source": source_digest,
        "lexical_review": verdict.receipt["receipt_digest"],
        "owned_effect_review": audit.evidence_digest,
        **import_facts,
    })




_REPO_FILE_POLICY_OWNER = 'vstd-repository-file-and-package-policy'
_REPO_FILE_POLICY_KINDS = frozenset([
    'ACTUATOR', 'ASSET', 'CONTROLLER', 'FINBOT', 'LEDGER', 'MARKET',
    'MEASUREMENT', 'PROTOCOL', 'ROBOT', 'SENSOR', 'TRANSACTION',
])
_REPO_FILE_POLICY_PINS = {'.gitattributes': 'sha256:af115bcdee4f4b73856b5187153cd558a1968c0e319f1f113828d9320c687f81', '.gitignore': 'sha256:ba38c119f6bb13bf6c262dc6f2052b7b0b574ba594a6c0202b4de74812e70a96', 'MANIFEST.in': 'sha256:264775ca3dd75ae2b4f93119b24de0be6a73b6bf3aaafeddf748f8a09f23b148'}
_REPO_FILE_POLICY_ATTRIBUTES = {('-text', 'whitespace=cr-at-eol'), ('binary',), ('text', 'eol=lf'), ('text=auto', 'eol=lf')}
_REPO_FILE_POLICY_PATTERN = re.compile('[A-Za-z0-9_.*/-]+')
_REPO_FILE_POLICY_INCLUDE = re.compile('scripts/[A-Za-z0-9_]+\\.py')


def _repo_file_policy_lines(raw):
    if len(raw) > 4096 or not raw.endswith(b"\n") or b"\r" in raw:
        raise ValueError("FILE_DECLARATION_BYTES_OUTSIDE_SCOPE")
    tokens = raw.decode("ascii", "strict").split("\n")
    if any(any(ord(ch) < 32 for ch in line) for line in tokens):
        raise ValueError("FILE_DECLARATION_CONTROL_CHARACTER")
    return [line for line in tokens if line and not line.startswith("#")]


def _repo_file_policy_pattern(value):
    return (_REPO_FILE_POLICY_PATTERN.fullmatch(value) is not None and not value.startswith("/")
            and not {"", ".", ".."}.intersection(value.rstrip("/").split("/")))


def _repo_file_policy_forms(material):
    if set(material) != set(_REPO_FILE_POLICY_PINS):
        raise ValueError("FILE_DECLARATION_DENOMINATOR_DIFFERS")
    attrs = []
    for line in _repo_file_policy_lines(material[".gitattributes"]):
        path, *row = line.split(" ")
        if not _repo_file_policy_pattern(path) or tuple(row) not in _REPO_FILE_POLICY_ATTRIBUTES:
            raise ValueError("FILE_DECLARATION_ATTRIBUTE_UNAVAILABLE")
        attrs.append([path, *row])
    ignored = _repo_file_policy_lines(material[".gitignore"])
    if any(not _repo_file_policy_pattern(path) for path in ignored):
        raise ValueError("FILE_DECLARATION_IGNORED_PATH_UNAVAILABLE")
    selected = []
    for line in _repo_file_policy_lines(material["MANIFEST.in"]):
        directive, _, path = line.partition(" ")
        if directive != "include" or _REPO_FILE_POLICY_INCLUDE.fullmatch(path) is None:
            raise ValueError("FILE_DECLARATION__REPO_FILE_POLICY_INCLUDE_UNAVAILABLE")
        selected.append(path)
    if not attrs or not ignored or not selected or len(selected) != len(set(selected)):
        raise ValueError("FILE_DECLARATION_DENOMINATOR_EMPTY_OR_DUPLICATE")
    return {"text_normalization": attrs, "ignore_path_patterns": ignored, "distribution_members": selected}


def _registered_repository_file_policy_absence(
        row: dict[str, Any], kind: str, paths: set[str],
        context: dict[str, Any], verdict: Any, observed: dict[str, Any],
) -> str | None:
    if (kind not in _REPO_FILE_POLICY_KINDS or row.get("kind") != "POLICY"
            or row.get("object_id") != _REPO_FILE_POLICY_OWNER
            or verdict.status != classification.refutation.UNKNOWN
            or verdict.code != "UNSUPPORTED_LANGUAGE"
            or verdict.receipt is None or paths != set(_REPO_FILE_POLICY_PINS)
            or set(row["surfaces"]) != {"file:" + name for name in _REPO_FILE_POLICY_PINS}
            or any(context["files"].get(name) != digest
                   for name, digest in _REPO_FILE_POLICY_PINS.items())):
        return None
    from verifier.runtime.package_original_kind_catalog_repository_assets import (
        REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS,
    )
    matches = [entry for entry in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS
               if entry.object_id == _REPO_FILE_POLICY_OWNER]
    if (len(matches) != 1 or matches[0].expected_primary != "POLICY"
            or set(matches[0].expected_owned_paths) != paths):
        return None
    owned_surfaces = [surface for surface in observed["surfaces"] if surface["path"] in paths]
    if ({surface["surface_id"] for surface in owned_surfaces} != set(row["surfaces"])
            or any(gap["path"] in paths for gap in observed["gaps"])):
        return None
    surface_ids = {surface["surface_id"] for surface in owned_surfaces}
    if any(binding["surface_id"] in surface_ids
           for name in ("source_import_bindings", "export_bindings") for binding in observed[name]):
        return None
    root = context.get("root")
    if root is None:
        return None
    material = {}
    try:
        for name, digest in _REPO_FILE_POLICY_PINS.items():
            file = root / name
            if not file.is_file() or file.resolve() != file:
                return None
            raw = file.read_bytes()
            if "sha256:" + sha256(raw).hexdigest() != digest:
                return None
            material[name] = raw
        forms = _repo_file_policy_forms(material)
        available = context["files"]
        if any(name not in available for name in forms["distribution_members"]):
            return None
        if any((root / name).read_bytes() != raw for name, raw in material.items()):
            return None
    except (OSError, UnicodeError, ValueError):
        return None
    return value_digest({
        "object_id": row["object_id"],
        "kind": kind,
        "scope": "exact normalization, ignore and source-distribution declarations",
        "files": _REPO_FILE_POLICY_PINS,
        "declaration_forms": forms,
        "stock_lexical_receipt": verdict.receipt["receipt_digest"],
    })



_LICENSE_DOCUMENT_OWNER = "vstd-vgsat-vendored-license-policy"
_LICENSE_DOCUMENT_ROLES = frozenset({
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "PROTOCOL", "ROBOT", "SENSOR", "TRANSACTION",
})
_LICENSE_DOCUMENT_PATH = "experiments/verifier_guided_sat/vendor/algotune/LICENSE"
_LICENSE_DOCUMENT_SOURCE = "sha256:466da4df62706a2da07f63aa037da8245e625bbb0349e676cb008c77084bf3e4"



_REPOSITORY_NOTICE_OWNER = "vstd-repository-legal-notices"
_REPOSITORY_NOTICE_FILES = {
    "LICENSE": ("sha256:c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4", 11357, 201),
    "NOTICE": ("sha256:4843948d0633de82e770f75bed6866e90adf20b0abb1e69fd82a38c98437147d", 52, 2),
}
_REPOSITORY_NOTICE_CONSUMERS = {
    'pyproject.toml': 'sha256:d7e47e16c01dbc7e64f0d71b7f5a9c942efadfbee4484b007aeaf2da8720ec2a',
    'examples/stored_components/build_reference_package.py': 'sha256:3409fd8b2b386501975084b1c340329aec9b2f7c5a51fdf48542082c65f652b5',
    'examples/scitt_native_interop/freeze_reconstruction.py': 'sha256:548aa2365572b9d81effc447499a71195de302b4af276df1dfa1707be5d15d24',
    'examples/scitt_native_interop/package_comparison.py': 'sha256:a83c95b58722647f4520177c98e63e82e421ebaa77423677cd045b05009d87dd',
}


def _registered_repository_notice_absence(
        row: dict[str, Any], kind: str, paths: set[str], context: dict[str, Any],
        verdict: Any, observed: dict[str, Any], declaration: dict[str, Any],
        represented_subjects: frozenset[str], graph: dict[str, Any], source_census_digest: str,
) -> str | None:
    """Check the owned notice documents and their relationship to the selected package."""
    from verifier.runtime import package_semantic_review_partitions as reviewed
    from verifier.runtime.package_original_kind_catalog_repository_assets import (
        REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS, _source_coordinate_digest,
    )

    owner = _REPOSITORY_NOTICE_OWNER
    anchors = [{"path": p, "sha256": v[0]} for p, v in _REPOSITORY_NOTICE_FILES.items()]
    surfaces = ["file:" + p for p in _REPOSITORY_NOTICE_FILES]
    receipt = verdict.receipt
    if (row["object_id"] != owner or row["kind"] != "POLICY" or kind not in _LICENSE_DOCUMENT_ROLES
            or row["operands"] or row["specializations"] or row["surfaces"] != surfaces
            or paths != set(_REPOSITORY_NOTICE_FILES)
            or verdict.status != classification.refutation.UNKNOWN or verdict.code != "UNSUPPORTED_LANGUAGE"
            or receipt is None or receipt.get("status") != classification.refutation.CLOSURE_UNKNOWN
            or receipt.get("object_id") != owner or receipt.get("kind") != kind or receipt.get("anchors") != anchors):
        return None

    spec = reviewed._SPECS[owner]
    audits = [audit for audit in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS if audit.object_id == owner]
    if (len(audits) != 1 or spec.primary_kind != row["kind"] or spec.operands or spec.specializations
            or spec.owned_paths != tuple(_REPOSITORY_NOTICE_FILES)
            or audits[0].expected_owned_paths != spec.owned_paths
            or audits[0].expected_source_coordinate_digest != _source_coordinate_digest(spec)
            or audits[0].expected_owned_content_digest != value_digest(anchors)
            or row["payload"] != {"representation_role": spec.representation_role}
            or row["reason"] != spec.necessity_reason + " Boundary: " + spec.consequence_boundary
            or row["classification"].get(kind) != {
                "reason": reviewed._REFUTATIONS.get((owner, kind)),
                "status": "DOES_NOT_APPLY",
                "evidence": anchors,
            }
            or any([item for item in declaration["objects"] if surface in item["surfaces"]] != [row]
                   for surface in surfaces)):
        return None

    census = observed["census"]
    graph_input = declaration.get("consequence_graph")
    if (census.get("census_digest") != source_census_digest
            or value_digest({key: value for key, value in census.items() if key != "census_digest"}) != source_census_digest
            or {entry["path"]: entry["sha256"] for entry in census["files"]} != context["files"]
            or graph_input is None or graph.get("graph_digest") != value_digest(graph_input)
            or type(represented_subjects) is not frozenset or owner in represented_subjects
            or graph["required_kinds"].get(owner) or graph["reachable_effects"].get(owner)
            or any(owner in (edge["source"], edge["target"]) for edge in graph_input["edges"])
            or any(effect["object_id"] == owner for effect in graph_input["effects"])
            or any(item["object_id"] == owner for field in ("execution_checks", "instance_checks")
                   for item in declaration.get(field, ()))):
        return None

    files = {item["path"]: item for item in census["files"] if item["path"] in paths}
    discovered = [entry for entry in observed["surfaces"] if entry["path"] in paths]
    if (set(files) != paths or len(discovered) != len(surfaces)
            or {entry["surface_id"] for entry in discovered} != set(surfaces)
            or any(entry["form"] != "file" or entry["source_kinds"] for entry in discovered)
            or any(gap["path"] in paths for gap in observed["gaps"])
            or any(link.get("target_path") in paths or link.get("target_surface_id") in surfaces
                   for link in observed["source_import_bindings"])):
        return None

    root = context.get("root")
    if root is None:
        return None
    reader = classification._source_reader(root)
    try:
        raw_by_path = {}
        for path, (digest, size, count) in _REPOSITORY_NOTICE_FILES.items():
            entry = files[path]
            physical = root / path
            if (entry["sha256"] != digest or entry["size"] != size
                    or entry["git_mode"] != "100644" or entry["provenance"] != "GIT_TRACKED"
                    or physical.resolve(strict=True) != physical or not physical.is_file()
                    or getattr(physical.lstat(), "st_file_attributes", 0) & 0x400):
                return None
            raw = reader(path)
            text = raw.decode("utf-8", errors="strict")
            if (len(raw) != size or "sha256:" + sha256(raw).hexdigest() != digest
                    or len(text.splitlines()) != count
                    or any(ord(char) < 32 and char not in "\r\n\t" for char in text)):
                return None
            raw_by_path[path] = raw
        for path, digest in _REPOSITORY_NOTICE_CONSUMERS.items():
            if context["files"].get(path) != digest:
                return None
            raw = reader(path)
            if "sha256:" + sha256(raw).hexdigest() != digest:
                return None
            raw_by_path[path] = raw
        closing_reader = classification._source_reader(root)
        if any(closing_reader(path) != original for path, original in raw_by_path.items()):
            return None
    except (OSError, UnicodeError, ValueError):
        return None

    return value_digest({
        "owner": owner,
        "kind": kind,
        "owned_notices": anchors,
        "declared_consequences": graph["graph_digest"],
        "source_census_digest": source_census_digest,
        "selected_passive_readers": _REPOSITORY_NOTICE_CONSUMERS,
        "catalog_owned_content": audits[0].expected_owned_content_digest,
        "scope": "CURRENT_NOTICE_SOURCE_BOUNDARY",
    })


def _registered_license_text_absence(
        row: dict[str, Any], kind: str, paths: set[str],
        context: dict[str, Any], verdict: Any, observed: dict[str, Any],
        declaration: dict[str, Any], represented_subjects: frozenset[str],
        graph: dict[str, Any]) -> str | None:
    """Bind a registered text input to the exact selected scope for this proof."""
    path = _LICENSE_DOCUMENT_PATH
    anchor = {"path": path, "sha256": _LICENSE_DOCUMENT_SOURCE}
    source = classification.refutation
    receipt = verdict.receipt
    if (row["object_id"] != _LICENSE_DOCUMENT_OWNER or kind not in _LICENSE_DOCUMENT_ROLES
            or paths != {path} or context["files"].get(path) != _LICENSE_DOCUMENT_SOURCE
            or verdict.status != source.UNKNOWN or verdict.code != "UNSUPPORTED_LANGUAGE"
            or receipt is None or receipt.get("anchors") != [anchor]
            or receipt.get("object_id") != _LICENSE_DOCUMENT_OWNER
            or receipt.get("kind") != kind or receipt.get("code") != "UNSUPPORTED_LANGUAGE"
            or receipt.get("status") != source.CLOSURE_UNKNOWN):
        return None

    from verifier.runtime.package_semantic_ownership_experiments import EXPERIMENT_OWNERSHIP_SPECS
    from verifier.runtime.package_original_kind_catalog_experiments_hardware import (
        EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS, _spec_source_coordinate_digest,
        owned_path_set_digest,
    )

    specs = [entry for entry in EXPERIMENT_OWNERSHIP_SPECS if entry.object_id == _LICENSE_DOCUMENT_OWNER]
    assignments = [entry for entry in EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS
                   if entry.object_id == _LICENSE_DOCUMENT_OWNER]
    if len(specs) != 1 or len(assignments) != 1:
        return None
    spec, assignment = specs[0], assignments[0]
    purpose = {
        "representation_role": spec.representation_role,
        "necessity_reason": spec.necessity_reason,
        "consequence_boundary": spec.consequence_boundary,
    }
    source_coordinate = _spec_source_coordinate_digest(spec)
    if (spec.primary_kind != "POLICY" or spec.owned_paths != (path,)
            or spec.specializations or spec.operands
            or assignment.expected_primary != spec.primary_kind
            or assignment.expected_owned_paths != spec.owned_paths
            or assignment.expected_owned_path_set_digest != owned_path_set_digest((path,))
            or assignment.expected_source_coordinate_digest != source_coordinate
            or any(getattr(assignment, "expected_" + key) != value for key, value in purpose.items())
            or row["kind"] != spec.primary_kind or row["operands"] or row["specializations"]
            or row["payload"] != {"representation_role": purpose["representation_role"]}
            or row["reason"] != purpose["necessity_reason"] + " Boundary: " + purpose["consequence_boundary"]):
        return None

    surface = "file:" + path
    declared_owners = [entry for entry in declaration["objects"] if surface in entry["surfaces"]]
    discovered = [entry for entry in observed["surfaces"] if entry["path"] == path]
    files = [entry for entry in observed["census"]["files"] if entry["path"] == path]
    if (declared_owners != [row] or row["surfaces"] != [surface]
            or len(discovered) != 1 or discovered[0]["surface_id"] != surface
            or discovered[0]["form"] != "file" or discovered[0]["source_kinds"]
            or len(files) != 1 or files[0]["sha256"] != _LICENSE_DOCUMENT_SOURCE
            or files[0]["size"] != 1117 or files[0]["git_mode"] != "100644"
            or files[0]["provenance"] != "GIT_TRACKED"
            or any(gap["path"] == path for gap in observed["gaps"])
            or any(link["target_path"] == path for link in observed["source_import_bindings"])):
        return None
    graph_input = declaration.get("consequence_graph")
    if (graph_input is None or _LICENSE_DOCUMENT_OWNER in represented_subjects
            or graph["required_kinds"].get(_LICENSE_DOCUMENT_OWNER)
            or any(_LICENSE_DOCUMENT_OWNER in (edge["source"], edge["target"])
                   for edge in graph_input["edges"])
            or any(effect["object_id"] == _LICENSE_DOCUMENT_OWNER for effect in graph_input["effects"])
            or any(item.get("object_id") == _LICENSE_DOCUMENT_OWNER
                   for item in (*declaration.get("instance_checks", ()),
                                *declaration.get("execution_checks", ())))):
        return None

    root = context.get("root")
    if root is None:
        return None
    try:
        target = root / path
        native = target.lstat()
        if (target.resolve(strict=True) != target or not target.is_file()
                or getattr(native, "st_file_attributes", 0) & 0x400):
            return None
        raw = classification._source_reader(root)(path)
        if len(raw) != 1117 or "sha256:" + sha256(raw).hexdigest() != _LICENSE_DOCUMENT_SOURCE:
            return None
        lines = raw.decode("utf-8", errors="strict")
        if (len(lines.splitlines()) != 21
                or any(ord(char) < 32 and char not in "\r\n\t" for char in lines)
                or classification._source_reader(root)(path) != raw):
            return None
    except (OSError, UnicodeError, ValueError):
        return None
    return value_digest({
        "object_id": _LICENSE_DOCUMENT_OWNER,
        "kind": kind,
        "scope": "registered immutable text has only its selected documentary source surface",
        "registered_purpose": purpose,
        "registered_review_scope": assignment.scope_reason,
        "registered_source_coordinate": source_coordinate,
        "validated_representation_subjects_digest": value_digest(sorted(represented_subjects)),
        "surface": discovered[0],
        "source": files[0],
        "selected_graph_digest": value_digest(graph_input),
        "lexical_review": receipt["receipt_digest"],
    })



_CITATION_METADATA_OWNER = "vstd-repository-citation-metadata"
_CITATION_METADATA_ROLES = frozenset({
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "POLICY", "PROTOCOL", "ROBOT", "SENSOR", "TRANSACTION",
})
_CITATION_METADATA_SOURCES = {
    ".zenodo.json": "sha256:cf81a2cc411d26c4d03c636eaaefa73bef2c5bd5ca9883eece2295e464556877",
    "CITATION.cff": "sha256:059918f64b9269481a9f9d39f18be36569b42a930f435f0a7cac615244837ba6",
}
_CITATION_FIELDS = frozenset({
    "cff-version", "title", "message", "type", "authors", "version",
    "license", "repository-code", "keywords",
})
_DEPOSIT_FIELDS = frozenset({
    "creators", "description", "keywords", "license", "title", "version", "upload_type",
})
_CITATION_PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/-]*")
_CITATION_AMBIGUOUS = re.compile(r"[-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?|\d{4}-\d\d-\d\d")
_CITATION_MARKUP = re.compile(r"<\s*(?:[!/]|[A-Za-z])|\$\{\{|\{\{\s*[#>]")


def _citation_text(value: Any) -> str:
    if (type(value) is not str or not value or len(value) > 2048
            or _CITATION_MARKUP.search(value)
            or any(ord(character) < 32 for character in value)):
        raise ValueError("CITATION_METADATA_TEXT_OUTSIDE_SCOPE")
    return value


def _citation_scalar(raw: str) -> str:
    if raw.startswith('"'):
        return _citation_text(strict_json_loads(raw))
    if (not _CITATION_PLAIN.fullmatch(raw) or _CITATION_AMBIGUOUS.fullmatch(raw)
            or raw.lower() in {"y", "n", "yes", "no", "on", "off", "null", "true", "false"}):
        raise ValueError("CITATION_METADATA_SCALAR_OUTSIDE_SCOPE")
    return _citation_text(raw)


def _citation_metadata_pair(owned: dict[str, bytes]) -> dict[str, Any]:
    """Read only the bounded, independently schema-reviewed metadata subset."""
    if owned.keys() != _CITATION_METADATA_SOURCES.keys():
        raise ValueError("CITATION_METADATA_PATHS_OUTSIDE_SCOPE")
    if any(not raw or len(raw) > 8192 for raw in owned.values()):
        raise ValueError("CITATION_METADATA_SIZE_OUTSIDE_SCOPE")
    citation: dict[str, Any] = {}
    active_list: str | None = None
    for line in owned["CITATION.cff"].decode("utf-8", "strict").splitlines():
        if line.startswith("  - ") and active_list:
            value = line[4:]
            if active_list == "authors":
                if not value.startswith("name: "):
                    raise ValueError("CITATION_METADATA_AUTHOR_OUTSIDE_SCOPE")
                entry: Any = {"name": _citation_scalar(value[6:])}
            else:
                entry = _citation_scalar(value)
            citation[active_list].append(entry)
            continue
        field, colon, raw = line.partition(":")
        if not colon or field not in _CITATION_FIELDS or field in citation:
            raise ValueError("CITATION_METADATA_FIELD_OUTSIDE_SCOPE")
        active_list = field if field in {"authors", "keywords"} else None
        if active_list and not raw:
            citation[field] = []
        elif not active_list and raw.startswith(" "):
            citation[field] = _citation_scalar(raw[1:])
        else:
            raise ValueError("CITATION_METADATA_LAYOUT_OUTSIDE_SCOPE")
    deposit = strict_json_loads(owned[".zenodo.json"].decode("utf-8", "strict"))
    if citation.keys() != _CITATION_FIELDS or type(deposit) is not dict or deposit.keys() != _DEPOSIT_FIELDS:
        raise ValueError("CITATION_METADATA_FIELDS_OUTSIDE_SCOPE")
    for value, people in ((citation, "authors"), (deposit, "creators")):
        for field in value.keys() - {people, "keywords"}:
            _citation_text(value[field])
        for field in (people, "keywords"):
            if type(value[field]) is not list or not 1 <= len(value[field]) <= 32:
                raise ValueError("CITATION_METADATA_LIST_OUTSIDE_SCOPE")
        for item in value[people]:
            if type(item) is not dict or item.keys() != {"name"}:
                raise ValueError("CITATION_METADATA_NAME_OUTSIDE_SCOPE")
            _citation_text(item["name"])
        for keyword in value["keywords"]:
            _citation_text(keyword)
    if (citation["cff-version"] != "1.2.0" or citation["type"] != "software"
            or deposit["upload_type"] != "software"
            or citation["repository-code"] != "https://github.com/TimeLordRaps/verifier"
            or any(citation[key] != deposit[key] for key in ("title", "version", "license", "keywords"))):
        raise ValueError("CITATION_METADATA_IDENTITY_DIFFERS")
    return {"citation": citation, "deposit": deposit}


_CITATION_BENCH_OWNER_KIND = (_CITATION_METADATA_OWNER, "BENCH")
_CITATION_BENCH_APPLIES = 'tier0-bench-vstd-repository-citation-metadata-3c01d884d2f6'
_CITATION_BENCH_REQUIRED = {
    'BENCH-1.1': 'tier1-required-8ebae54ffe7fd28b52ac1af8e9daa1950046bfd3df83060f64f9a2d8a5b94f2b',
    'BENCH-1.2': 'tier1-required-c95b2daa438f758956f1e7792c76d248f5bc1e2ebe5446d9665fc8ed4ab90529',
    'BENCH-1.4': 'tier1-required-1eadd2223e583e5a8f4c294a68c6e539d309818f18f1f89aac9cba73879932bc',
    'BENCH-2.1': 'tier2-required-9598e52d03db957f02fa2e1698733ee66ca202bc01c1146c6852ff84d8eaab9e',
    'BENCH-3.6': 'tier3-required-66924ac4c1fa43fad561765035231f3285b6e5220ea875e4a72382c598cee7a2',
}
_CITATION_BENCH_READERS = {
    '.github/workflows/ci.yml': 'sha256:5d2387a7b424801ea6425354fa761e45cd6ad08e814969a7d0aed448f7ccffe0',
    '.github/workflows/release.yml': 'sha256:8dbc660e5ab5618ab0bfe4cc6563531a24b1f02799e5a048c767d077820cc74d',
    'pyproject.toml': 'sha256:d7e47e16c01dbc7e64f0d71b7f5a9c942efadfbee4484b007aeaf2da8720ec2a',
    'scripts/check_acronyms.py': 'sha256:71508ccc37351fe079368c3574f6721a2ba524492a73787741b0f5488321777b',
    'scripts/check_presentation.py': 'sha256:9793d4e474acc9c639c44df3ce42680b630c96acc8caca8aff637cbcac02c85e',
    'scripts/check_public_estate_sync.py': 'sha256:3866ebfab8f1512421872050c689b2d40e27cf9061bb36f233042c6d1ec11383',
    'scripts/check_release_metadata.py': 'sha256:40ec1c8f29e8f4c18bb1f5de0184151b90f59aa9b0f63f7ed2613a46bb99bc2d',
    'scripts/preflight.py': 'sha256:04631ee735248af418f758f281f165394d5996eec6f1815c3426fd8e9cf5235b',
}


def _citation_bench_reason_seal(selection: Any, row: dict[str, Any]) -> str | None:
    from verifier.runtime.tier_zero_reasoning.integration import RootReasonSelection, documented_applicability_answers

    if (type(selection) is not RootReasonSelection or selection.authority.get("path") != "reasons.vstd"
            or selection.authority.get("only_authored_reason_input") is not True):
        return None
    applies = [answer for answer in documented_applicability_answers(selection, [row])
               if answer["object_kind"] == "BENCH"]
    demands = [entry for entry in selection.obligation_decisions
               if entry["object_id"] == _CITATION_METADATA_OWNER and entry["coordinate"].startswith("BENCH-")
               and "-4." not in entry["coordinate"]]
    if (applies != [{"object_id": _CITATION_METADATA_OWNER, "object_kind": "BENCH",
                    "decision": "APPLIES", "reason_id": _CITATION_BENCH_APPLIES}]
            or len(demands) != len(_CITATION_BENCH_REQUIRED)
            or any(entry["decision"] != "REQUIRED" for entry in demands)
            or {entry["coordinate"]: entry["reason_id"] for entry in demands} != _CITATION_BENCH_REQUIRED):
        return None
    return value_digest({"ledger": selection.authority["sha256"], "applies": applies,
                         "required": sorted(_CITATION_BENCH_REQUIRED.items())})


def _citation_bench_consumer_seal(root: Path, files: dict[str, str]) -> str | None:
    """Bind the reviewed readers, including the gate to separately selected release work."""
    reader = classification._source_reader(root)
    pins = {**_CITATION_METADATA_SOURCES, **_CITATION_BENCH_READERS}
    try:
        if any(files.get(path) != expected for path, expected in pins.items()):
            return None
        captured = {path: reader(path) for path in pins}
        if any("sha256:" + sha256(raw).hexdigest() != pins[path] for path, raw in captured.items()):
            return None
        pair = _citation_metadata_pair({path: captured[path] for path in _CITATION_METADATA_SOURCES})
        if any(reader(path) != raw for path, raw in captured.items()):
            return None
    except (OSError, ValueError):
        return None
    return value_digest({
        "scope": "citation and deposit provide metadata and can veto an independently selected release",
        "benchmark_selection": "no domain, problem set, oracle, attempt policy or resource budget",
        "readers": _CITATION_BENCH_READERS, "typed_pair": value_digest(pair),
    })



def _registered_citation_metadata_absence(
        row: dict[str, Any], kind: str, paths: set[str], context: dict[str, Any],
        verdict: Any, observed: dict[str, Any], declaration: dict[str, Any],
        represented_subjects: frozenset[str], graph: dict[str, Any], *,
        bench_reason_seal: str | None = None, source_census_digest: str | None = None) -> str | None:
    """Replay the registered citation pair as data for the selected role boundaries."""
    owner = _CITATION_METADATA_OWNER
    sources = _CITATION_METADATA_SOURCES
    anchors = [{"path": path, "sha256": sha} for path, sha in sources.items()]
    surfaces = {"file:" + path for path in sources}
    receipt = verdict.receipt
    if (row["object_id"] != owner or row["kind"] != "DATA" or (kind not in _CITATION_METADATA_ROLES and kind != "BENCH")
            or row["specializations"] or row["operands"] or set(row["surfaces"]) != surfaces
            or len(row["surfaces"]) != 2 or paths != sources.keys()
            or any(context["files"].get(path) != sha for path, sha in sources.items())
            or verdict.status != classification.refutation.UNKNOWN or verdict.code != "UNSUPPORTED_LANGUAGE"
            or verdict.detail != "CITATION.cff" or receipt is None or receipt.get("anchors") != anchors
            or receipt.get("object_id") != owner or receipt.get("kind") != kind
            or receipt.get("code") != "UNSUPPORTED_LANGUAGE"
            or receipt.get("status") != classification.refutation.CLOSURE_UNKNOWN):
        return None

    from verifier.runtime.package_original_kind_catalog_repository_assets import (
        REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS, _source_coordinate_digest, owned_path_set_digest,
    )
    from verifier.runtime.package_semantic_ownership_repository_assets import REPOSITORY_ASSET_OWNERSHIP_SPECS

    specs = [spec for spec in REPOSITORY_ASSET_OWNERSHIP_SPECS if spec.object_id == owner]
    audits = [audit for audit in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS if audit.object_id == owner]
    if len(specs) != 1 or len(audits) != 1:
        return None
    spec, audit = specs[0], audits[0]
    coordinate = _source_coordinate_digest(spec)
    if (spec.primary_kind != "DATA" or spec.owned_paths != tuple(sources) or spec.specializations or spec.operands
            or audit.expected_primary != "DATA" or audit.expected_owned_paths != spec.owned_paths
            or audit.expected_owned_path_set_digest != owned_path_set_digest(spec.owned_paths)
            or audit.expected_source_coordinate_digest != coordinate
            or audit.expected_owned_content_digest != value_digest(anchors)
            or row["payload"] != {"representation_role": spec.representation_role}
            or row["reason"] != spec.necessity_reason + " Boundary: " + spec.consequence_boundary):
        return None

    selected_graph = declaration.get("consequence_graph")
    if (type(represented_subjects) is not frozenset or owner in represented_subjects
            or [item for item in declaration["objects"] if surfaces.intersection(item["surfaces"])] != [row]
            or selected_graph is None or graph["required_kinds"].get(owner)
            or any(owner in (edge["source"], edge["target"]) for edge in selected_graph["edges"])
            or any(item["object_id"] == owner for item in selected_graph["effects"])
            or any(item["object_id"] == owner for field in ("instance_checks", "execution_checks")
                   for item in declaration.get(field, ()))):
        return None
    discovered = [entry for entry in observed["surfaces"] if entry["path"] in paths]
    files = [entry for entry in observed["census"]["files"] if entry["path"] in paths]
    if (len(discovered) != 2 or {entry["surface_id"] for entry in discovered} != surfaces
            or any(entry["form"] != "file" or entry["source_kinds"] for entry in discovered)
            or len(files) != 2 or {entry["path"] for entry in files} != paths
            or any(entry["git_mode"] != "100644" or entry["provenance"] != "GIT_TRACKED"
                   or entry["sha256"] != sources[entry["path"]] for entry in files)
            or any(gap["path"] in paths for gap in observed["gaps"])
            or any(binding.get("target_path") in paths or binding.get("target_surface_id") in surfaces
                   or binding.get("surface_id") in surfaces for binding in observed["source_import_bindings"])):
        return None

    root = context.get("root")
    if root is None:
        return None
    reader = classification._source_reader(root)
    raw: dict[str, bytes] = {}
    try:
        for file in files:
            path = file["path"]
            candidate = root / path
            info = candidate.lstat()
            if (candidate.resolve(strict=True) != candidate or not candidate.is_file() or info.st_nlink != 1
                    or getattr(info, "st_file_attributes", 0) & 0x400 or info.st_size > 8192):
                return None
            raw[path] = reader(path)
            if len(raw[path]) != file["size"] or "sha256:" + sha256(raw[path]).hexdigest() != sources[path]:
                return None
        parsed = _citation_metadata_pair(raw)
        if any(reader(path) != data for path, data in raw.items()):
            return None
    except (OSError, RecursionError, ValueError):
        return None
    bench = {}
    if kind == "BENCH":
        from verifier.runtime.package_original_kind_catalog_repository_assets import _REPOSITORY_CITATION_BENCH_REASON

        if (row["classification"].get("DATA", {}).get("status") != "APPLIES"
                or row["classification"][kind] != {
                    "status": "DOES_NOT_APPLY", "reason": _REPOSITORY_CITATION_BENCH_REASON, "evidence": anchors,
                }):
            return None
        census = observed["census"]
        approved_paths = set(sources) | set(_CITATION_BENCH_READERS)
        if any(entry["git_mode"] != "100644" or entry["provenance"] != "GIT_TRACKED"
               for entry in census["files"] if entry["path"] in approved_paths):
            return None
        if (bench_reason_seal is None or source_census_digest is None
                or graph.get("graph_digest") != value_digest(selected_graph)
                or graph.get("reachable_effects", {}).get(owner)
                or census.get("census_digest") != source_census_digest
                or {entry["path"]: entry["sha256"] for entry in census["files"]} != context["files"]
                or value_digest({key: value for key, value in census.items() if key != "census_digest"})
                != source_census_digest):
            return None
        consumer = _citation_bench_consumer_seal(root, context["files"])
        if consumer is None:
            return None
        bench = {"benchmark_consumer": consumer, "retained_reasons": bench_reason_seal,
                 "source_census": source_census_digest, "decision": value_digest(row["classification"][kind])}
    return value_digest({
        "object_id": owner, "kind": kind, "scope": "registered citation and deposit metadata pair",
        **bench,
        "registered_source_coordinate": coordinate, "indexed_content": anchors,
        "typed_metadata": value_digest(parsed), "source_surfaces": discovered,
        "validated_representation_subjects_digest": value_digest(sorted(represented_subjects)),
        "selected_graph_digest": value_digest(selected_graph), "lexical_review": receipt["receipt_digest"],
    })


_CONTRIBUTION_FORM_OWNER = "vstd-github-contribution-form-policy"
_CONTRIBUTION_FORM_CONFIG = ".github/ISSUE_TEMPLATE/config.yml"
_CONTRIBUTION_FORM_ROLES = frozenset({
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "PROTOCOL", "ROBOT", "SENSOR", "TRANSACTION",
}) | _ALL_ORIGINAL_NON_OBJECT_KINDS
_CONTRIBUTION_FORM_SOURCES = {
    ".github/ISSUE_TEMPLATE/config.yml":
        "sha256:afe612c456b278b048833bfd6aa2ac5340ac70a08951c75bb3c55dc3f12d5528",
    ".github/ISSUE_TEMPLATE/counterexample.yml":
        "sha256:00862d1892a01a8ebc8623b6b33e4633110faa85d6be7972f2396842e1348191",
    ".github/ISSUE_TEMPLATE/implementation-report.yml":
        "sha256:dd627051d3ee0c648e9bd0178e7f1cfded9689b567f165b48e82208033036cdb",
    ".github/ISSUE_TEMPLATE/specification-ambiguity.yml":
        "sha256:3123b57cdb8ad1d42d9ab4a19a65a4b6eba34477e5d43ce5a178709daeebddbb",
    ".github/PULL_REQUEST_TEMPLATE.md":
        "sha256:e6b91f1be39061901906e3c7ee99dba576ee50382ea3dadb61f006f8dd82aa8e",
}
_CONTRIBUTION_FORM_SURFACES = "sha256:f53b72c2571abc48f5efc16a4327920a85ef3e5f2a16fb131798d32be64242fb"
_CONTRIBUTION_FORM_WORKER = "sha256:af0c7b4963db52bc339bc329a070aa769aa57595698a540f58e2f048784d96c8"


def _registered_contribution_form_absence(
        row: dict[str, Any], kind: str, paths: set[str], context: dict[str, Any],
        verdict: Any, observed: dict[str, Any], declaration: dict[str, Any],
        represented_subjects: frozenset[str], graph: dict[str, Any]) -> str | None:
    """Describe eleven absent roles on the exact configured contribution forms.

    The issue contact link, hosted submission, default labels, and pull-request
    promotion record are genuine interaction boundaries. The reviewed claim is
    limited to the absence of these reviewed non-policy roles in this selected
    static representation.
    """
    owner = _CONTRIBUTION_FORM_OWNER
    sources = _CONTRIBUTION_FORM_SOURCES
    yaml_paths = {path for path in sources if path.endswith(".yml")}
    anchors = [{"path": path, "sha256": sha} for path, sha in sources.items()]
    receipt = verdict.receipt
    if (row["object_id"] != owner or row["kind"] != "POLICY" or kind not in _CONTRIBUTION_FORM_ROLES
            or row["specializations"] or row["operands"] or paths != sources.keys()
            or len(row["surfaces"]) != 271 or value_digest(sorted(row["surfaces"])) != _CONTRIBUTION_FORM_SURFACES
            or any(context["files"].get(path) != sha for path, sha in sources.items())
            or verdict.status != classification.refutation.UNKNOWN or verdict.code != "UNSUPPORTED_LANGUAGE"
            or verdict.detail != _CONTRIBUTION_FORM_CONFIG or receipt is None or receipt.get("anchors") != anchors
            or receipt.get("object_id") != owner or receipt.get("kind") != kind
            or receipt.get("code") != "UNSUPPORTED_LANGUAGE"
            or receipt.get("status") != classification.refutation.CLOSURE_UNKNOWN):
        return None

    from verifier.runtime.package_original_kind_catalog_repository_assets import (
        REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS, _source_coordinate_digest, owned_path_set_digest,
    )
    from verifier.runtime.package_semantic_ownership_repository_assets import REPOSITORY_ASSET_OWNERSHIP_SPECS

    specs = [spec for spec in REPOSITORY_ASSET_OWNERSHIP_SPECS if spec.object_id == owner]
    audits = [audit for audit in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS if audit.object_id == owner]
    if len(specs) != 1 or len(audits) != 1:
        return None
    spec, audit = specs[0], audits[0]
    coordinate = _source_coordinate_digest(spec)
    if (spec.primary_kind != "POLICY" or spec.owned_paths != tuple(sources) or spec.specializations or spec.operands
            or audit.expected_primary != "POLICY" or audit.expected_owned_paths != spec.owned_paths
            or audit.expected_owned_path_set_digest != owned_path_set_digest(spec.owned_paths)
            or audit.expected_source_coordinate_digest != coordinate
            or audit.expected_owned_content_digest != value_digest(anchors)
            or row["payload"] != {"representation_role": spec.representation_role}
            or row["reason"] != spec.necessity_reason + " Boundary: " + spec.consequence_boundary):
        return None

    surfaces = set(row["surfaces"])
    selected_graph = declaration.get("consequence_graph")
    if (type(represented_subjects) is not frozenset or owner in represented_subjects
            or [item for item in declaration["objects"] if surfaces.intersection(item["surfaces"])] != [row]
            or selected_graph is None or graph["required_kinds"].get(owner)
            or any(owner in (edge["source"], edge["target"]) for edge in selected_graph["edges"])
            or any(item["object_id"] == owner for item in selected_graph["effects"])
            or any(item["object_id"] == owner for field in ("instance_checks", "execution_checks")
                   for item in declaration.get(field, ()))):
        return None

    discovered = [entry for entry in observed["surfaces"] if entry["path"] in paths]
    files = [entry for entry in observed["census"]["files"] if entry["path"] in paths]
    forms = {
        "file", "YAMLNode", "GitHubIssueConfig", "GitHubIssueContactLink",
        "GitHubIssueForm", "GitHubIssueFormControl",
    }
    if (len(discovered) != len(surfaces) or {entry["surface_id"] for entry in discovered} != surfaces
            or any(entry["form"] not in forms or entry["source_kinds"] or entry["hints"]
                   or entry["unresolved_marker"] for entry in discovered)
            or sum(entry["form"] == "GitHubIssueContactLink" for entry in discovered) != 1
            or len(files) != len(paths) or {entry["path"] for entry in files} != paths
            or any(entry["git_mode"] != "100644" or entry["provenance"] != "GIT_TRACKED"
                   or entry["sha256"] != sources[entry["path"]] for entry in files)
            or any(gap["path"] in paths for gap in observed["gaps"])
            or any(binding.get("target_path") in paths or binding.get("target_surface_id") in surfaces
                   or binding.get("surface_id") in surfaces for binding in observed["source_import_bindings"])):
        return None

    workflow = observed["workflow_binding"]
    mechanism = workflow.get("mechanism")
    documents = [document for document in workflow["documents"] if document["path"] in paths]
    if (type(mechanism) is not dict or mechanism.get("worker") != _CONTRIBUTION_FORM_WORKER
            or len(documents) != len(yaml_paths) or {item["path"] for item in documents} != yaml_paths
            or any(item["source_digest"] != sources[item["path"]]
                   or item["scope"] != "STATIC_DOCUMENT_GRAMMAR_NOT_HOSTED_BEHAVIOR"
                   or item["dialect"] != ("GITHUB_ISSUE_CONFIG" if item["path"] == _CONTRIBUTION_FORM_CONFIG
                                          else "GITHUB_ISSUE_FORM")
                   or item["surface_id"] not in surfaces for item in documents)
            or any(item.get("path") in paths or item.get("target_path") in paths
                   or item.get("surface_id") in surfaces for field in (
                       "commands", "references", "external_references", "expressions")
                   for item in workflow[field])):
        return None

    root = context.get("root")
    if root is None:
        return None
    reader = classification._source_reader(root)
    try:
        for file in files:
            path = file["path"]
            candidate = root / path
            info = candidate.lstat()
            if (candidate.resolve(strict=True) != candidate or not candidate.is_file() or info.st_nlink != 1
                    or getattr(info, "st_file_attributes", 0) & 0x400 or info.st_size > 8192):
                return None
            raw = reader(path)
            if len(raw) != file["size"] or "sha256:" + sha256(raw).hexdigest() != sources[path]:
                return None
    except (OSError, RecursionError, ValueError):
        return None
    return value_digest({
        "object_id": owner, "kind": kind,
        "scope": "fixed contribution issue and pull-request form representation",
        "registered_source_coordinate": coordinate, "indexed_content": anchors,
        "typed_documents": value_digest(documents), "reviewed_worker": _CONTRIBUTION_FORM_WORKER,
        "source_surfaces": _CONTRIBUTION_FORM_SURFACES,
        "validated_representation_subjects_digest": value_digest(sorted(represented_subjects)),
        "selected_graph_digest": value_digest(selected_graph), "lexical_review": receipt["receipt_digest"],
    })


_EXPERIMENT_ENVIRONMENT_OWNER = "vstd-vgsat-environment-declarations"
_EXPERIMENT_ENVIRONMENT_KINDS = frozenset({
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "ROBOT", "SENSOR", "TRANSACTION",
})
_EXPERIMENT_ENVIRONMENT_ROW = "sha256:39ee8a41ea30ab78b3f6e1ce75b053c8afd93dee713c7e599ca42ea0bf9ba0c0"
_EXPERIMENT_ENVIRONMENT_PREFIX = "experiments/verifier_guided_sat/"
_EXPERIMENT_ENVIRONMENT_OWNED = (".gitignore", "requirements-experiment.txt", "selected-tools.lock")
_EXPERIMENT_ENVIRONMENT_INPUTS = {
    '.gitignore': ('sha256:035be897b00b2e4df85234618e91ae2c91213ba53b2bf492fc890efec505f2ae', 7),
    'requirements-experiment.txt': ('sha256:a15feeb32b718b95225a18fa5d5b8044bf4bacf636e29915376ea0e9654f2da4', 93),
    'selected-tools.lock': ('sha256:c6ff85f3d65f06cf82d72812b0599dcb554c4a7715be45c3bad76bce1d276489', 3851),
    'README.md': ('sha256:984afce1cec5866602f3f3055cf166353081a639392d05ba072c2d975fde64a3', 5960),
    'freeze-manifest.json': ('sha256:285750dc96e4d0e34b6cdd7f050c94b16c27f0b9af742598a33b220876bef758', 5001),
    'tests/test_manifests_and_audit.py': ('sha256:ce166b7bb121094e4998343e681bfb21b1b977dbe0fb74357389833f1f62ff8c', 2359),
    'verifier_guided_sat/canonical.py': ('sha256:241fdd1d836046383521d1ce868d9753687df1aa42745a80de1f60ff12fc7186', 1682),
    'verifier_guided_sat/freeze.py': ('sha256:51bee8cfbfa7e5c4ec7ff0356f02df5a7b59c433061e7397773afa2afcc1a4a3', 4578),
    'verifier_guided_sat/external_verifiers.py': ('sha256:7b3e9a95713a698c63654e2197fa6709c1d748611ef104bc6c1f94fedc0df460', 6879),
    'vendor/algotune/LICENSE': ('sha256:466da4df62706a2da07f63aa037da8245e625bbb0349e676cb008c77084bf3e4', 1117),
    'vendor/algotune/graph_isomorphism/graph_isomorphism.py': ('sha256:1d4f87f6d77388aeed776aa7eef78e870d81cfc1b4367ae98e3d2c763f080e50', 8259),
    'vendor/algotune/integer_factorization/integer_factorization.py': ('sha256:278590723d48b09edc02766e7fc8453d167ec74ea998f2b1ac038c0e494000d5', 6699),
    'vendor/algotune/stable_matching/stable_matching.py': ('sha256:57ff7206757f355bbd9bf4541cbccfd4fc20e5d30fe03ed6246b6849e4eab524', 4267),
}


def _registered_experiment_environment_absence(
        row: dict[str, Any], kind: str, paths: set[str], context: dict[str, Any],
        verdict: Any, observed: dict[str, Any], declaration: dict[str, Any],
        represented_subjects: frozenset[str], graph: dict[str, Any], source_census_digest: str,
) -> str | None:
    """Review the exact experiment configuration and its pinned local readers."""
    owner = _EXPERIMENT_ENVIRONMENT_OWNER
    prefix = _EXPERIMENT_ENVIRONMENT_PREFIX
    owned = {prefix + path for path in _EXPERIMENT_ENVIRONMENT_OWNED}
    surfaces = {"file:" + path for path in owned}
    anchors = [{"path": prefix + path, "sha256": _EXPERIMENT_ENVIRONMENT_INPUTS[path][0]}
               for path in _EXPERIMENT_ENVIRONMENT_OWNED]
    receipt = verdict.receipt
    if (kind not in _EXPERIMENT_ENVIRONMENT_KINDS or row["object_id"] != owner
            or paths != owned or set(row["surfaces"]) != surfaces
            or value_digest(row) != _EXPERIMENT_ENVIRONMENT_ROW
            or verdict.status != classification.refutation.UNKNOWN
            or verdict.code != "UNSUPPORTED_LANGUAGE" or verdict.detail != prefix + ".gitignore"
            or type(receipt) is not dict or receipt.keys() != classification.refutation.RECEIPT_KEYS
            or receipt["object_id"] != owner or receipt["kind"] != kind
            or receipt["status"] != classification.refutation.CLOSURE_UNKNOWN
            or (receipt["code"], receipt["detail"]) != (verdict.code, verdict.detail)
            or receipt["anchors"] != anchors or receipt["census_digest"] != value_digest(anchors)
            or receipt["decision_row_digest"] != value_digest(row["classification"][kind])
            or receipt["mechanism_digest"] != context["mechanism_digest"]
            or receipt["closure_digest"] != classification.refutation.closure_digest(kind)
            or receipt["receipt_digest"] != value_digest({k: v for k, v in receipt.items() if k != "receipt_digest"})
            or any([item for item in declaration["objects"] if surface in item["surfaces"]] != [row]
                   for surface in surfaces)):
        return None

    census = observed["census"]
    graph_input = declaration.get("consequence_graph")
    if (census.get("census_digest") != source_census_digest
            or value_digest({key: value for key, value in census.items() if key != "census_digest"}) != source_census_digest
            or {entry["path"]: entry["sha256"] for entry in census["files"]} != context["files"]
            or graph_input is None or graph.get("graph_digest") != value_digest(graph_input)
            or type(represented_subjects) is not frozenset or owner in represented_subjects
            or graph["required_kinds"].get(owner) or graph["reachable_effects"].get(owner)
            or any(owner in (edge["source"], edge["target"]) for edge in graph_input["edges"])
            or any(effect["object_id"] == owner for effect in graph_input["effects"])
            or any(item["object_id"] == owner for field in ("execution_checks", "instance_checks")
                   for item in declaration.get(field, ()))):
        return None

    found = [surface for surface in observed["surfaces"] if surface["path"] in owned]
    if (len(found) != len(surfaces) or {surface["surface_id"] for surface in found} != surfaces
            or any(surface["form"] != "file" or surface["source_kinds"] or surface["hints"] for surface in found)
            or any(gap["path"] in owned for gap in observed["gaps"])
            or any(link.get("source_path") in owned or link.get("target_path") in owned
                   or link.get("target_surface_id") in surfaces for link in observed["source_import_bindings"])):
        return None

    root = context.get("root")
    if root is None:
        return None
    targets = {prefix + path for path in _EXPERIMENT_ENVIRONMENT_INPUTS}
    entries = {item["path"]: item for item in census["files"] if item["path"] in targets}
    if entries.keys() != targets:
        return None
    try:
        read = classification._source_reader(root)
        raw = {}
        for relative, (digest, size) in _EXPERIMENT_ENVIRONMENT_INPUTS.items():
            path = prefix + relative
            entry = entries[path]
            if (entry["sha256"] != digest or entry["size"] != size
                    or entry["git_mode"] != "100644" or entry["provenance"] != "GIT_TRACKED"):
                return None
            member = read(path)
            if len(member) != size or "sha256:" + sha256(member).hexdigest() != digest:
                return None
            raw[relative] = member
        # The tool declaration records versions, substrate attempts, and local
        # verifier sources. The freeze and vendor readers bind these bytes.
        lock = strict_json_loads(raw["selected-tools.lock"].decode("utf-8"))
        freeze = strict_json_loads(raw["freeze-manifest.json"].decode("utf-8"))
        requirements = raw["requirements-experiment.txt"].decode("ascii").splitlines()
        frozen = freeze["files"]
        versions = {name + "==" + row["version"] for name, row in lock["verifier_dependencies"].items()}
        pins = lock["external_verifier_suite"]["vendored_files"]
        if (raw[".gitignore"] != b".work/\n" or len(requirements) != 6
                or set(requirements) != versions | {lock["sat_engine"]["binding"], "pytest==8.4.1"}
                or any(frozen[path] != _EXPERIMENT_ENVIRONMENT_INPUTS[path][0]
                       for path in ("requirements-experiment.txt", "selected-tools.lock",
                                    "verifier_guided_sat/canonical.py", "verifier_guided_sat/freeze.py",
                                    "verifier_guided_sat/external_verifiers.py"))
                or pins != {path.removeprefix("vendor/algotune/"): digest
                            for path, (digest, _) in _EXPERIMENT_ENVIRONMENT_INPUTS.items()
                            if path.startswith("vendor/algotune/")}):
            return None
        close = classification._source_reader(root)
        if any(close(prefix + path) != content for path, content in raw.items()):
            return None
    except (KeyError, OSError, TypeError, UnicodeError, ValueError):
        return None

    return value_digest({
        "mechanism": "vgsat-environment-declarations-bounded-absence-v1",
        "owner": owner, "kind": kind, "declaration": _EXPERIMENT_ENVIRONMENT_ROW,
        "source_census": source_census_digest, "consequence_graph": graph["graph_digest"],
        "representation_membership": value_digest(sorted(represented_subjects)),
        "classification_mechanism": context["mechanism_digest"],
        "stock_unsupported_language_receipt": receipt["receipt_digest"],
        "inputs": _EXPERIMENT_ENVIRONMENT_INPUTS,
    })


_UV_LOCK_OWNER = "vstd-root-uv-dependency-resolution"
_UV_LOCK_PATH = "uv.lock"
_UV_LOCK_SHA = "sha256:bdcc3dc0714806b473182f1eb81b20be9cc45cbd9889d829aadc47c1a4a55447"
_UV_LOCK_SELECTED_ROW = "sha256:6ebfcf72606b8b59ec547d9ddfbfa4995ae2d80d23bbb17035ee5cdccac053c8"
_UV_LOCK_HISTORICAL_ROW = "sha256:59cae1a60d26775b9428313ddbccd3411370c4d356f2eee7a78f623f5895368f"
_UV_LOCK_TYPED = "sha256:ca89e56406fd871179c0081eae1ffcdcdd05ced083d8695e94cdd02143369d4d"
_UV_LOCK_PROJECT = "sha256:f73dfc880f72cbe50df3f263e44d995625ae753466680d8c1c13a5cdbdd58e85"
_UV_LOCK_KINDS = frozenset({
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "ROBOT", "SENSOR", "TRANSACTION",
})
_UV_LOCK_INPUTS = {
    _UV_LOCK_PATH: _UV_LOCK_SHA,
    "pyproject.toml": "sha256:d7e47e16c01dbc7e64f0d71b7f5a9c942efadfbee4484b007aeaf2da8720ec2a",
    "src/verifier/runtime/package_source_profile_carry.py": "sha256:685b898f53cfd208f76c35b8a36407910d01d0d4207f3299017a0c655c4b71ed",
    "src/verifier/runtime/package_semantic_ownership_repository_assets.py": "sha256:105e0037735a133f2fb1edbae9634b1ac8e58b5436401af72294c60b094438ff",
    "src/verifier/runtime/package_semantic_review_partitions.py": "sha256:9bd32aa7539981390000ff59e4f43cb3b60740b9661898674dd059efdde6d22a",
    "src/verifier/runtime/package_manifest_migration.py": "sha256:789ad7e204e0e56f440cceec9c15775441293c9835d2460ecf2dc224ff63e0bc",
    "src/verifier/runtime/self_polish_estate.py": "sha256:48aa2fdc9ccc4c334f3512b38303ec08b95f0113dc7745c213808d73c579c7a2",
}


_UV_LOCK_CATALOG = "src/verifier/runtime/package_original_kind_catalog_repository_assets.py"
_UV_LOCK_CATALOG_BASE = "sha256:c32498a0b5a2f64afb63c1739f4df16f9bfa7768ee771f84815f4feb3ef3c023"
_UV_LOCK_DOCUMENTATION_OWNER = "vstd-documentation-derived-metadata"
_UV_LOCK_DOCUMENTATION_BASE = b"sha256:21b8402ce254179e848d6d38f7f5f72075f5e4978a70a6fe04dd1a96c40a82d1"
_UV_LOCK_DOCUMENTATION_PATHS = (
    "docs/API_MEMBER_SUMMARIES.json",
    "docs/PR_SOURCE_FEATURES.json",
    "docs/PR_SOURCE_FEATURES.part-02.json",
    "docs/platform-component-contracts.json",
)


def _uv_lock_catalog_review(source: bytes, files: dict[str, str]) -> str | None:
    """Recheck the generated documentation aggregate as the sole varying literal."""
    line = rb'^    "vstd-documentation-derived-metadata": "(sha256:[0-9a-f]{64})",$'
    matches = list(re.finditer(line, source, flags=re.MULTILINE))
    if len(matches) != 1:
        return None
    selected = matches[0]
    start, end = selected.span(1)
    normalized = source[:start] + _UV_LOCK_DOCUMENTATION_BASE + source[end:]
    if "sha256:" + sha256(normalized).hexdigest() != _UV_LOCK_CATALOG_BASE:
        return None
    # This ordered array of ASCII paths and digest strings is canonicalized in
    # the same format as the catalog's owned_content_digest and source generator.
    inventory = [{"path": path, "sha256": files[path]} for path in _UV_LOCK_DOCUMENTATION_PATHS]
    current = value_digest(inventory)
    return current if current.encode("ascii") == selected.group(1) else None


def _registered_uv_lock_absence(
        row: dict[str, Any], kind: str, paths: set[str], context: dict[str, Any],
        verdict: Any, observed: dict[str, Any], declaration: dict[str, Any],
        represented_subjects: frozenset[str], graph: dict[str, Any], source_census_digest: str,
        registry: dict[str, contracts.KindContract],
        *, compiled_cache: dict[tuple[Any, ...], Any] | None = None,
) -> str | None:
    """Document reviewed effect-role exclusions for the exact root resolution data record."""
    owner, path = _UV_LOCK_OWNER, _UV_LOCK_PATH
    surface = "file:" + path
    anchors = [{"path": path, "sha256": _UV_LOCK_SHA}]
    receipt = verdict.receipt
    if (kind not in _UV_LOCK_KINDS or row["object_id"] != owner or paths != {path}
            or row["surfaces"] != [surface] or value_digest(row) != _UV_LOCK_SELECTED_ROW
            or verdict.status != classification.refutation.UNKNOWN or verdict.code != "UNSUPPORTED_LANGUAGE"
            or verdict.detail != path or type(receipt) is not dict
            or receipt.keys() != classification.refutation.RECEIPT_KEYS
            or receipt["object_id"] != owner or receipt["kind"] != kind
            or receipt["status"] != classification.refutation.CLOSURE_UNKNOWN
            or (receipt["code"], receipt["detail"]) != (verdict.code, verdict.detail)
            or receipt["anchors"] != anchors or receipt["census_digest"] != value_digest(anchors)
            or receipt["decision_row_digest"] != value_digest(row["classification"][kind])
            or receipt["mechanism_digest"] != context["mechanism_digest"]
            or receipt["closure_digest"] != classification.refutation.closure_digest(kind)
            or receipt["receipt_digest"] != value_digest({key: item for key, item in receipt.items()
                                                           if key != "receipt_digest"})):
        return None

    census = observed["census"]
    graph_input = declaration.get("consequence_graph")
    if (census.get("census_digest") != source_census_digest
            or value_digest({key: item for key, item in census.items() if key != "census_digest"}) != source_census_digest
            or {item["path"]: item["sha256"] for item in census["files"]} != context["files"]
            or [item for item in declaration["objects"] if surface in item["surfaces"]] != [row]
            or any(owner in item["operands"].get("agent", ()) for item in declaration["objects"])
            or graph_input is None or graph.get("graph_digest") != value_digest(graph_input)
            or type(represented_subjects) is not frozenset or owner in represented_subjects
            or graph["required_kinds"].get(owner) or graph["reachable_effects"].get(owner)
            or any(owner in (edge["source"], edge["target"]) for edge in graph_input["edges"])
            or any(effect["object_id"] == owner for effect in graph_input["effects"])
            or any(item["object_id"] == owner for field in ("execution_checks", "instance_checks")
                   for item in declaration.get(field, ()))):
        return None
    found = [item for item in observed["surfaces"] if item["path"] == path]
    if (len(found) != 1 or found[0]["surface_id"] != surface or found[0]["form"] != "file"
            or found[0]["source_kinds"] or found[0]["hints"]
            or any(gap["path"] == path for gap in observed["gaps"])
            or any(link.get("source_path") == path or link.get("target_path") == path
                   or link.get("target_surface_id") == surface
                   for field in ("source_import_bindings", "export_bindings", "markup_code_references")
                   for link in observed.get(field, ()))):
        return None

    root = context.get("root")
    source_paths = {*_UV_LOCK_INPUTS, _UV_LOCK_CATALOG, *_UV_LOCK_DOCUMENTATION_PATHS}
    entries = {item["path"]: item for item in census["files"] if item["path"] in source_paths}
    if root is None or entries.keys() != source_paths:
        return None
    try:
        from verifier.runtime import package_original_kind_catalog_repository_assets as catalog
        from verifier.runtime import package_source_profile_carry, self_polish_estate

        if (Path(catalog.__file__).resolve() != root / _UV_LOCK_CATALOG
                or Path(package_source_profile_carry.__file__).resolve()
                != root / "src/verifier/runtime/package_source_profile_carry.py"
                or Path(self_polish_estate.__file__).resolve() != root / "src/verifier/runtime/self_polish_estate.py"
                or package_source_profile_carry._UV_LOCK_CURRENT_ROW != _UV_LOCK_HISTORICAL_ROW
                or package_source_profile_carry._UV_LOCK_SOURCES[path][1] != _UV_LOCK_SHA):
            return None
        selected = {}
        selected_pins = {}
        for relative in sorted(source_paths):
            entry = entries[relative]
            digest = _UV_LOCK_INPUTS.get(relative, entry["sha256"])
            selected_pins[relative] = digest
            tracked = (entry["provenance"], entry["git_mode"]) == ("GIT_TRACKED", "100644")
            regular_untracked = (entry["provenance"], entry["git_mode"]) == (
                "WORKTREE_UNTRACKED_NONIGNORED", "UNTRACKED_REGULAR",
            )
            if (entry["sha256"] != digest or not 0 < entry["size"] <= 2 * 1024 * 1024
                    or not (tracked or regular_untracked and relative not in {_UV_LOCK_PATH, "pyproject.toml"})):
                return None
            content = package_source_profile_carry._read_review_source(root, relative)
            if (len(content) != entry["size"] or "sha256:" + sha256(content).hexdigest() != digest
                    or (root / relative).lstat().st_nlink != 1):
                return None
            selected[relative] = content
        documentation = _uv_lock_catalog_review(selected[_UV_LOCK_CATALOG], selected_pins)
        if (documentation is None
                or catalog._EXPECTED_OWNED_CONTENT_DIGESTS.get(_UV_LOCK_DOCUMENTATION_OWNER) != documentation
                or catalog.owned_content_digest(_UV_LOCK_DOCUMENTATION_PATHS, root) != documentation):
            return None
        backend = self_polish_estate._toml_backend()
        if backend is None:
            return None
        lock = backend.loads(selected[path].decode("utf-8"))
        project = backend.loads(selected["pyproject.toml"].decode("utf-8"))["project"]
        if value_digest(lock) != _UV_LOCK_TYPED or value_digest(project) != _UV_LOCK_PROJECT:
            return None
        cache_key = (
            "uv_lock",
            context["mechanism_digest"],
            source_census_digest,
            value_digest(declaration["objects"]),
            tuple(sorted(selected_pins.items())),
        )
        if compiled_cache is not None and cache_key in compiled_cache:
            compiled = compiled_cache[cache_key]
        else:
            compiled, = package_source_profile_carry._uv_lock_current_compiler(
                root, declaration["objects"], context["files"], registry,
            )
            if compiled_cache is not None:
                compiled_cache[cache_key] = compiled
        missing = row["classification"].keys() - compiled["classification"].keys()
        blank = {name: row["classification"][name] for name in missing}
        no_evidence = {"status": "UNRESOLVED", "reason": "UNRESOLVED.", "evidence": []}
        if len(blank) != 24 or any(item != no_evidence for item in blank.values()):
            return None
        full = {**compiled, "classification": {**compiled["classification"], **blank}}
        if full != row or any(
            package_source_profile_carry._read_review_source(root, relative) != content
            or (root / relative).lstat().st_nlink != 1 for relative, content in selected.items()
        ):
            return None
    except (KeyError, OSError, RecursionError, TypeError, UnicodeError, ValueError):
        return None

    return value_digest({
        "mechanism": "exact-root-uv-lock-data-role-boundary-v1", "owner": owner, "kind": kind,
        "declaration": _UV_LOCK_SELECTED_ROW, "typed_lock": _UV_LOCK_TYPED, "project": _UV_LOCK_PROJECT,
        "consequence_graph": graph["graph_digest"], "source_census": source_census_digest,
        "representation_membership": value_digest(sorted(represented_subjects)),
        "classification_mechanism": context["mechanism_digest"],
        "stock_unsupported_language_receipt": receipt["receipt_digest"], "inputs": selected_pins,
        "reviewed_documentation_aggregate": documentation,
    })


_DISTRIBUTION_OWNER = "vstd-generated-distribution-metadata"
_DISTRIBUTION_BASE = "src/verifier_standard.egg-info/"
_DISTRIBUTION_KINDS = frozenset({
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "POLICY", "PROTOCOL", "ROBOT", "SENSOR", "TRANSACTION",
})
_DISTRIBUTION_ROW = "sha256:d1c708ad2f6011e25e19638c49b7d3e4f9cc800b07ffa29a732bc637d8e839ab"
_DISTRIBUTION_HISTORICAL_ROW = "sha256:50709f352ed08b3051160aae26b2394ed27cafc9d16051c8b8cebb3964aa37c8"
_DISTRIBUTION_TYPED = "sha256:b99e14898259f82741b248d9e1692d4e28f0376d5fe88193c0c024c057022b0e"
# The source roster gained nine package/test paths. All six metadata files
# remain data, including the three console-script declarations checked below.
_DISTRIBUTION_ROSTER_REVIEWS = {
    _DISTRIBUTION_ROW: (1533, "sha256:d8ee3c62b43328e520376b08eb42053bfb79094038eaf504a676a9120f5c6a5c", _DISTRIBUTION_TYPED),
    "sha256:86f6e30ed1c73af5f47d17fbbe7179ce522968f66ece0f9c438f1a21d3802b15": (
        1542, "sha256:71a171de2bed7d76531fb11549714a2771aef6156b5939f9662e62fae59e3562",
        "sha256:7af34f30e6366f045e161815b0070dfea840ab74e8ce1d1d27ce54f3809baba3"),
}
_DISTRIBUTION_SUPPORT = {
    **{path: digest for path, digest in _UV_LOCK_INPUTS.items() if path != _UV_LOCK_PATH},
    "src/verifier/runtime/public_cli.py": "sha256:59bfb6d6e566fc9c6631bde23f14fb11f585f2b86507512361a2042802711352",
}


def _distribution_metadata_projection(captured: dict[str, bytes], project: dict[str, Any], *, roster_size: int = 1533) -> str | None:
    """Interpret the exact metadata headers and console-script declarations."""
    from email.parser import Parser
    from re import ASCII, fullmatch

    headers = Parser().parsestr(captured[_DISTRIBUTION_BASE + "PKG-INFO"].decode("utf-8"))
    single = [headers.get_all(field, []) for field in ("Metadata-Version", "Name", "Version")]
    if headers.defects or any(len(values) != 1 or not values[0].strip() for values in single):
        return None
    metadata_version, name, version = (values[0] for values in single)

    lines = captured[_DISTRIBUTION_BASE + "entry_points.txt"].decode("utf-8").splitlines()
    if not lines or lines[0] != "[console_scripts]":
        return None
    entries = []
    names = set()
    for line in lines[1:]:
        match = fullmatch(r"([a-zA-Z0-9_][a-zA-Z0-9_.-]*)[ \t]*=[ \t]*([a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*:[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*)",
                          line, flags=ASCII)
        if match is None or match[1] in names:
            return None
        names.add(match[1])
        entries.append(["console_scripts", match[1], match[2]])
    entries.sort()
    declared = sorted(["console_scripts", script, target] for script, target in project["scripts"].items())
    extras = sorted(headers.get_all("Provides-Extra") or ())
    roster = captured[_DISTRIBUTION_BASE + "SOURCES.txt"].decode("utf-8").splitlines()
    requirements = headers.get_all("Requires-Dist")
    if ((name, version) != (project["name"], project["version"])
            or entries != declared or len(entries) != 3
            or extras != sorted(project["optional-dependencies"]) or len(extras) != 15
            or type(requirements) is not list or len(requirements) != 29
            or len(roster) != roster_size or len(set(roster)) != len(roster)):
        return None
    return value_digest({
        "metadata_version": metadata_version, "name": name, "version": version,
        "requirements": requirements, "extras": extras, "scripts": entries,
        "declared_source_roster": value_digest(roster), "declared_source_count": len(roster),
        "top_level": captured[_DISTRIBUTION_BASE + "top_level.txt"].decode("utf-8").splitlines(),
        "dependency_links": captured[_DISTRIBUTION_BASE + "dependency_links.txt"].decode("utf-8").split(),
    })


def _distribution_actuator_paragraph_projection(raw: bytes) -> tuple[str, list[int]] | None:
    """Locate the single PKG-INFO overview disclaimer paragraph and mask only 'actuates'."""
    paragraph = _README_ACTUATOR_PARAGRAPH.encode("utf-8")
    start = raw.find(paragraph)
    if start < 0 or raw.count(paragraph) != 1 or raw[:start].count(b"\n") != 675:
        return None
    if raw[start - 2 : start] != b"\n\n" or raw[start + len(paragraph) : start + len(paragraph) + 2] != b"\n\n":
        return None
    word = _README_ACTUATOR_WORD.encode("ascii")
    begin = start + paragraph.index(word)
    end = begin + len(word)
    return (raw[:begin] + b" " * len(word) + raw[end:]).decode("utf-8"), [begin, end]


def _registered_distribution_metadata_absence(
        row: dict[str, Any], kind: str, paths: set[str], context: dict[str, Any],
        verdict: Any, observed: dict[str, Any], declaration: dict[str, Any],
        represented_subjects: frozenset[str], graph: dict[str, Any], source_census_digest: str,
        registry: dict[str, contracts.KindContract],
        *, compiled_cache: dict[tuple[Any, ...], Any] | None = None,
) -> str | None:
    """Document reviewed effect-role exclusions for the exact generated metadata record."""
    owner = _DISTRIBUTION_OWNER
    row_digest = value_digest(row)
    reviewed = _DISTRIBUTION_ROSTER_REVIEWS.get(row_digest)
    actuator_mode = kind == "ACTUATOR"
    expected_code = classification.refutation.REFERENCE_CODE if actuator_mode else "UNSUPPORTED_LANGUAGE"
    expected_detail = (
        _DISTRIBUTION_BASE + "PKG-INFO references " + _README_ACTUATOR_WORD
        if actuator_mode else _DISTRIBUTION_BASE + "PKG-INFO"
    )
    expected_receipt_status = (
        classification.refutation.CLOSURE_FAIL if actuator_mode else classification.refutation.CLOSURE_UNKNOWN
    )
    if (kind not in _DISTRIBUTION_KINDS or row["object_id"] != owner
            or reviewed is None
            or verdict.status != classification.refutation.UNKNOWN
            or verdict.code != expected_code or verdict.detail != expected_detail):
        return None

    from verifier.runtime import package_original_kind_catalog_repository_assets as catalog
    from verifier.runtime import package_source_profile_carry as carry, self_polish_estate

    roster_size, roster_digest, typed_digest = reviewed
    owned = {path: pair[1] for path, pair in carry._GENERATED_METADATA_SOURCES.items()}
    owned[_DISTRIBUTION_BASE + "SOURCES.txt"] = roster_digest
    surfaces = {"file:" + path for path in owned}
    anchors = [{"path": path, "sha256": digest} for path, digest in sorted(owned.items())]
    receipt = verdict.receipt
    if (len(owned) != 6 or paths != owned.keys() or set(row["surfaces"]) != surfaces
            or carry._GENERATED_METADATA_CURRENT_ROW != _DISTRIBUTION_HISTORICAL_ROW
            or type(receipt) is not dict or receipt.keys() != classification.refutation.RECEIPT_KEYS
            or receipt["object_id"] != owner or receipt["kind"] != kind
            or receipt["status"] != expected_receipt_status
            or (receipt["code"], receipt["detail"]) != (verdict.code, verdict.detail)
            or receipt["anchors"] != anchors or receipt["census_digest"] != value_digest(anchors)
            or receipt["decision_row_digest"] != value_digest(row["classification"][kind])
            or receipt["mechanism_digest"] != context["mechanism_digest"]
            or receipt["closure_digest"] != classification.refutation.closure_digest(kind)
            or receipt["receipt_digest"] != value_digest({key: item for key, item in receipt.items()
                                                           if key != "receipt_digest"})):
        return None
    census = observed["census"]
    graph_input = declaration.get("consequence_graph")
    if (census.get("census_digest") != source_census_digest
            or value_digest({key: item for key, item in census.items() if key != "census_digest"}) != source_census_digest
            or {item["path"]: item["sha256"] for item in census["files"]} != context["files"]
            or any([item for item in declaration["objects"] if surface in item["surfaces"]] != [row]
                   for surface in surfaces)
            or any(owner in item["operands"].get("agent", ()) for item in declaration["objects"])
            or graph_input is None or graph["graph_digest"] != value_digest(graph_input)
            or type(represented_subjects) is not frozenset or owner in represented_subjects
            or graph["required_kinds"].get(owner) or graph["reachable_effects"].get(owner)
            or any(owner in (edge["source"], edge["target"]) for edge in graph_input["edges"])
            or any(effect["object_id"] == owner for effect in graph_input["effects"])
            or any(item["object_id"] == owner for field in ("execution_checks", "instance_checks")
                   for item in declaration.get(field, ()))):
        return None
    found = [item for item in observed["surfaces"] if item["path"] in owned]
    if (len(found) != len(surfaces) or {item["surface_id"] for item in found} != surfaces
            or any(item["form"] != "file" or item["source_kinds"] or item["hints"] for item in found)
            or any(gap["path"] in owned for gap in observed["gaps"])
            or any(link.get("source_path") in owned or link.get("target_path") in owned
                   or link.get("target_surface_id") in surfaces
                   for field in ("source_import_bindings", "export_bindings", "markup_code_references")
                   for link in observed.get(field, ()))):
        return None

    root = context.get("root")
    cli_path = "src/verifier/runtime/public_cli.py"
    cli_digest = context["files"].get(cli_path)
    # The successor only adds optional gate run metadata forwarding.
    if cli_digest not in {
        _DISTRIBUTION_SUPPORT[cli_path],
        "sha256:2ba378d9e4ce9b2f9c977d5fda9be196508728c660bb83105162b399f3f19507",
        "sha256:1b5989d1fe5bf5d17cd97fda4bd971e126dcf832ac94381ff8c7808260b834cd",
        "sha256:a5846acb946586c5d2f97de3808f28c936562cfd85fb78f434ccd77d2c4658f0",
    }:
        return None
    partitions_path = "src/verifier/runtime/package_semantic_review_partitions.py"
    partitions_digest = context["files"].get(partitions_path)
    # The reviewed successor only rebinds the runtime ledger test declaration.
    if partitions_digest not in {
        _DISTRIBUTION_SUPPORT[partitions_path],
        "sha256:cb54d4ebc374cbf8630fef49a213513fbdd1d2bda74d9e77394a8aef8d827268",
        "sha256:92bd68658cc3074aa0e3f3a8462c441650c373a994317fce3ed98ca1fd78ec13",
    }:
        return None
    fixed = {**owned, **_DISTRIBUTION_SUPPORT, cli_path: cli_digest, partitions_path: partitions_digest}
    selected_paths = {*fixed, _UV_LOCK_CATALOG, *_UV_LOCK_DOCUMENTATION_PATHS}
    entries = {item["path"]: item for item in census["files"] if item["path"] in selected_paths}
    if root is None or entries.keys() != selected_paths:
        return None
    required_origins = (
        (catalog, _UV_LOCK_CATALOG),
        (carry, "src/verifier/runtime/package_source_profile_carry.py"),
        (self_polish_estate, "src/verifier/runtime/self_polish_estate.py"),
    )
    try:
        if any(Path(module.__file__).resolve() != root / relative for module, relative in required_origins):
            return None
        selected, pins = {}, {}
        for relative in sorted(selected_paths):
            entry = entries[relative]
            expected = fixed.get(relative, entry["sha256"])
            mode = (entry["provenance"], entry["git_mode"])
            if (entry["sha256"] != expected or not 0 < entry["size"] <= 2 * 1024 * 1024
                    or (mode != ("GIT_TRACKED", "100644") and (
                        relative in owned or relative == "pyproject.toml"
                        or mode != ("WORKTREE_UNTRACKED_NONIGNORED", "UNTRACKED_REGULAR")
                    ))):
                return None
            raw = carry._read_review_source(root, relative)
            if (len(raw) != entry["size"] or "sha256:" + sha256(raw).hexdigest() != expected
                    or (root / relative).lstat().st_nlink != 1):
                return None
            selected[relative], pins[relative] = raw, expected
        documentation = _uv_lock_catalog_review(selected[_UV_LOCK_CATALOG], pins)
        if (documentation is None
                or catalog._EXPECTED_OWNED_CONTENT_DIGESTS.get(_UV_LOCK_DOCUMENTATION_OWNER) != documentation
                or catalog.owned_content_digest(_UV_LOCK_DOCUMENTATION_PATHS, root) != documentation):
            return None
        backend = self_polish_estate._toml_backend()
        if backend is None:
            return None
        project = backend.loads(selected["pyproject.toml"].decode("utf-8"))["project"]
        if _distribution_metadata_projection(selected, project, roster_size=roster_size) != typed_digest:
            return None
        cache_key = (
            "dist_metadata",
            context["mechanism_digest"],
            source_census_digest,
            value_digest(declaration["objects"]),
            tuple(sorted(pins.items())),
        )
        if compiled_cache is not None and cache_key in compiled_cache:
            compiled = compiled_cache[cache_key]
        else:
            compiled, = carry._generated_metadata_current_compiler(root, declaration["objects"], context["files"], registry)
            if compiled_cache is not None:
                compiled_cache[cache_key] = compiled
        missing = row["classification"].keys() - compiled["classification"].keys()
        blanks = {name: row["classification"][name] for name in missing}
        if len(blanks) != 24 or any(item != {"status": "UNRESOLVED", "reason": "UNRESOLVED.", "evidence": []}
                                    for item in blanks.values()):
            return None
        if {**compiled, "classification": {**compiled["classification"], **blanks}} != row:
            return None
        if any(carry._read_review_source(root, relative) != raw or (root / relative).lstat().st_nlink != 1
               for relative, raw in selected.items()):
            return None
        extra_boundary: dict[str, Any] = {}
        if kind == "ACTUATOR":
            projection = _distribution_actuator_paragraph_projection(selected[_DISTRIBUTION_BASE + "PKG-INFO"])
            if projection is None:
                return None
            masked_text, span = projection
            outcome = classification.refutation._scan_boundary_references(
                classification.refutation._CLOSURES[kind],
                [(_DISTRIBUTION_BASE + "PKG-INFO", masked_text)],
            )
            if outcome != (classification.refutation.CLOSURE_UNKNOWN, "UNSUPPORTED_LANGUAGE", _DISTRIBUTION_BASE + "PKG-INFO"):
                return None
            extra_boundary = {
                "documentary_paragraph": value_digest(_README_ACTUATOR_PARAGRAPH),
                "span_utf8_bytes": span,
                "projected_lexical_input": "sha256:" + sha256(masked_text.encode("utf-8")).hexdigest(),
                "projected_lexical_result": list(outcome),
            }
    except (KeyError, OSError, RecursionError, TypeError, UnicodeError, ValueError):
        return None

    return value_digest({
        "mechanism": "exact-generated-distribution-metadata-role-boundary-v1",
        "owner": owner, "kind": kind, "declaration": row_digest, "typed_metadata": typed_digest,
        "source_census": source_census_digest, "consequence_graph": graph["graph_digest"],
        "representation_membership": value_digest(sorted(represented_subjects)),
        "classification_mechanism": context["mechanism_digest"],
        "stock_unsupported_language_receipt": receipt["receipt_digest"],
        "reviewed_documentation_aggregate": documentation, "inputs": pins,
        **extra_boundary,
    })


_README_ACTUATOR_OWNER = "vstd-repository-overview"
_README_ACTUATOR_PATH = "README.md"
_README_ACTUATOR_SHA = "sha256:3c60faee394a8ff6b62921f0b88fe76f6aadb79547b75fa1babb23fb51a06b92"
_README_ACTUATOR_ROW = "sha256:067fa25ebe26810cf5884da4eb4455d57861d65967284a9d646caed6427c967c"
_README_ACTUATOR_WORD = "actuates"
_README_ACTUATOR_PARAGRAPH = """MARKET, ROBOT and FINBOT have nine retained routes, one per kind per tier, through
the `verifier-retained-added-kind-behavioral-1` adapter. Exact manifest-selected
request, policy, certificate and owned source bytes replay through their installed
checkers, bound to the current object and collection. The replay never actuates
hardware, submits an order or moves money, and does not establish venue or legal
authority, physical safety, real settlement, real balances, external confinement
or runtime correspondence. A missing selection or exact source-bound refutation
remains `UNKNOWN`."""


def _readme_actuator_paragraph_projection(raw: bytes) -> tuple[str, list[int]] | None:
    """Locate the fixed documentary occurrence; the caller must bind the full source."""
    paragraph = _README_ACTUATOR_PARAGRAPH.encode("utf-8")
    start = raw.find(paragraph)
    if start < 0 or raw.count(paragraph) != 1 or raw[:start].count(b"\n") != 605:
        return None
    if raw[start-2:start] != b"\n\n" or raw[start+len(paragraph):start+len(paragraph)+2] != b"\n\n":
        return None
    word = _README_ACTUATOR_WORD.encode("ascii")
    begin = start + paragraph.index(word)
    end = begin + len(word)
    return (raw[:begin] + b" " * len(word) + raw[end:]).decode("utf-8"), [begin, end]


def _registered_readme_actuator_absence(
        row: dict[str, Any], kind: str, paths: set[str], context: dict[str, Any],
        verdict: Any, observed: dict[str, Any], declaration: dict[str, Any],
        represented_subjects: frozenset[str], graph: dict[str, Any],
        source_census_digest: str) -> str | None:
    """Document the registered README's restricted actuator boundary."""
    owner = _README_ACTUATOR_OWNER
    path = _README_ACTUATOR_PATH
    surfaces = ["file:" + path]
    anchors = [{"path": path, "sha256": _README_ACTUATOR_SHA}]
    refutation = classification.refutation
    receipt = verdict.receipt
    if (row["object_id"] != owner or kind != "ACTUATOR" or paths != {path}
            or row["surfaces"] != surfaces or value_digest(row) != _README_ACTUATOR_ROW
            or context["files"].get(path) != _README_ACTUATOR_SHA
            or verdict.status != refutation.UNKNOWN or verdict.code != refutation.REFERENCE_CODE
            or verdict.detail != path + " references " + _README_ACTUATOR_WORD
            or receipt is None or receipt.get("status") != refutation.CLOSURE_FAIL
            or receipt.get("code") != verdict.code or receipt.get("anchors") != anchors
            or receipt.get("object_id") != owner or receipt.get("kind") != kind
            or receipt.get("closure_digest") != refutation.closure_digest(kind)
            or refutation.closure_digest(kind) != refutation._PINNED_CLOSURE_DIGESTS.get(kind)
            or classification._closed_effect_blocker(context, None, paths, kind) is not None):
        return None

    from verifier.runtime.package_original_kind_catalog_repository_assets import (
        REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS, _source_coordinate_digest, owned_path_set_digest,
    )
    from verifier.runtime.package_semantic_ownership_repository_assets import REPOSITORY_ASSET_OWNERSHIP_SPECS

    specs = [spec for spec in REPOSITORY_ASSET_OWNERSHIP_SPECS if spec.object_id == owner]
    audits = [audit for audit in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS if audit.object_id == owner]
    if len(specs) != 1 or len(audits) != 1:
        return None
    spec, audit = specs[0], audits[0]
    coordinate = _source_coordinate_digest(spec)
    if (spec.primary_kind != "DATA" or spec.owned_paths != (path,) or spec.specializations or spec.operands
            or audit.expected_primary != "DATA" or audit.expected_owned_paths != (path,)
            or audit.expected_owned_path_set_digest != owned_path_set_digest((path,))
            or audit.expected_source_coordinate_digest != coordinate
            or audit.expected_owned_content_digest != value_digest(anchors)
            or row["payload"] != {"representation_role": spec.representation_role}
            or row["reason"] != spec.necessity_reason + " Boundary: " + spec.consequence_boundary):
        return None

    census = observed["census"]
    if (census.get("census_digest") != source_census_digest
            or value_digest({key: value for key, value in census.items() if key != "census_digest"})
            != source_census_digest
            or {entry["path"]: entry["sha256"] for entry in census["files"]} != context["files"]):
        return None
    selected_graph = declaration.get("consequence_graph")
    graph_digest = value_digest(selected_graph)
    if (type(represented_subjects) is not frozenset or owner in represented_subjects
            or [item for item in declaration["objects"] if surfaces[0] in item["surfaces"]] != [row]
            or selected_graph is None or graph.get("graph_digest") != graph_digest
            or graph["required_kinds"].get(owner) or graph["reachable_effects"].get(owner)
            or any(owner in (edge["source"], edge["target"]) for edge in selected_graph["edges"])
            or any(item["object_id"] == owner for item in selected_graph["effects"])
            or any(item["object_id"] == owner for field in ("instance_checks", "execution_checks")
                   for item in declaration.get(field, ()))):
        return None

    discovered = [entry for entry in observed["surfaces"] if entry["path"] == path]
    files = [entry for entry in census["files"] if entry["path"] == path]
    if (len(discovered) != 1 or discovered[0]["surface_id"] != surfaces[0]
            or discovered[0]["form"] != "file" or discovered[0]["source_kinds"]
            or len(files) != 1 or files[0]["git_mode"] != "100644"
            or files[0]["provenance"] != "GIT_TRACKED" or files[0]["sha256"] != _README_ACTUATOR_SHA
            or any(gap["path"] == path for gap in observed["gaps"])
            or any(binding.get("target_path") == path or binding.get("target_surface_id") == surfaces[0]
                   or binding.get("surface_id") == surfaces[0]
                   for binding in observed["source_import_bindings"])):
        return None

    root = context.get("root")
    if root is None:
        return None
    document = root / path
    try:
        info = document.lstat()
        if (document.resolve(strict=True) != document or not document.is_file() or info.st_nlink != 1
                or getattr(info, "st_file_attributes", 0) & 0x400
                or info.st_size != files[0]["size"] or info.st_size > refutation.MAX_CLOSURE_BYTES):
            return None
        raw = classification._source_reader(root)(path)
        if len(raw) != info.st_size or "sha256:" + sha256(raw).hexdigest() != _README_ACTUATOR_SHA:
            return None
        projection = _readme_actuator_paragraph_projection(raw)
        if projection is None:
            return None
        text, span = projection
        outcome = refutation._scan_boundary_references(refutation._CLOSURES[kind], [(path, text)])
        if outcome != (refutation.CLOSURE_PASS, refutation.PASS_CODE, ""):
            return None
        if classification._source_reader(root)(path) != raw:
            return None
    except (OSError, ValueError):
        return None
    return value_digest({
        "mechanism": "README_NEGATED_ACTUATOR_DOCUMENTARY_SPAN_V2",
        "object_id": owner, "kind": kind, "owner_declaration": _README_ACTUATOR_ROW,
        "registered_source_coordinate": coordinate, "indexed_content": anchors, "source_surfaces": discovered,
        "validated_representation_subjects_digest": value_digest(sorted(represented_subjects)),
        "source_census_digest": source_census_digest, "selected_graph_digest": graph_digest,
        "assessed_graph_digest": value_digest(graph), "stock_lexical_refusal": receipt["receipt_digest"],
        "documentary_paragraph": value_digest(_README_ACTUATOR_PARAGRAPH), "span_utf8_bytes": span,
        "projected_lexical_input": "sha256:" + sha256(text.encode("utf-8")).hexdigest(),
        "projected_lexical_result": list(outcome),
    })




_RECORDED_PROOF_OWNER = "vstd-risc0-recorded-proof"
_RECORDED_PROOF_BASE = "examples/zizk_artifact_first/risc0/"
_RECORDED_PROOF_FILES = {
    "recorded-proof/public.json": (2590, "188098e6ba1ac940475f15e0a4304ff08d678d98a9ed708dbe41dc6dde596b76"),
    "recorded-proof/receipt.msgpack": (301835, "04813c4757ba4efbdad9d51d50d7402f3a98f6c23e53b9b58cce8af12ef9caa2"),
    "recorded-proof/self-test-results.json": (377, "e4c1bff21fb6161221276157fa96af6661af8635da35970ba12e462881f2c6fe"),
}
_RECORDED_PROOF_READERS = {
    "host/src/main.rs": "968b8dc95b87f5ffe39f12a00107f72189b4b34d327eacf83a9aec0fb297141b",
    "types/src/lib.rs": "69f9b66c60bee93e85349e07af9a5f6724d372e5da0107a2d4aeae4c8b7991f8",
    "Cargo.lock": "22649aec332451586fe23d31a451082e875151f128cc8794593d1be4b0e3821d",
}
_RECORDED_PROOF_DECLARATION = "sha256:9ed1a7a62eaf197cbde93d167e2a56297792cace2f33d247b7676e69bbbc5986"
_RECORDED_PROOF_0464_ROW = "sha256:521eddf151bdb3344fddc28d2350cf085dac0a22cfc489c5838f421aadd0f4c0"
_RECORDED_PROOF_0464_SCRIPT_PROFILE = "sha256:3a494394bb370b38664780beb46f9c854f8b60abec6ef623d64ab3abc62a11c5"
_RECORDED_PROOF_PINNED_ROWS = (
    _RECORDED_PROOF_DECLARATION,
    "sha256:b415e1021d074ee654a5b43370ad411725d801cad34907d017abfbc11a198855",
    "sha256:35a887625e86f0241117bc67e0a1c50a1611165030894d1a1d9001367ba24b62",
    "sha256:5d99fef24cde4f6976fd99fb51eeecffc190e199b8eb987b834f3ce2cca2894f",
    _RECORDED_PROOF_0464_ROW,
    "sha256:09acb3bbe864449dafd4cbd8073c206cf72acb060bad2286f31ff9ef0cf847b7",
    "sha256:c0aa76f490db4c485febdaf5c0c865927e363868bbfe3e6d6d31aab878d899ec",
)
_RECORDED_PROOF_NONTARGETS = frozenset({"ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET", "ROBOT", "SENSOR", "TRANSACTION"})


_RECORDED_RESULTS_OWNER = "vstd-vgsat-public-result-records"
_RECORDED_RESULTS_BASE = "experiments/verifier_guided_sat/"
_RECORDED_RESULTS_KINDS = frozenset({"ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET", "ROBOT", "SENSOR", "TRANSACTION"})
_RECORDED_RESULTS_LENGTH = 35_535_280
_RECORDED_RESULTS_FILES = {
    "PUBLIC_AUDIT.md": (3849,
        "sha256:83fc95bfc099a22d3f5f217332a4bfcff5e6397aa44d43006afb3994c294700d"),
    "PUBLIC_RESULT.md": (12031,
        "sha256:0203199dbffd915fef6c2b628984d7760e091a60a002ca71cdd2f6cab7f2cf42"),
    "results/baseline.json.gz": (1592114,
        "sha256:0d6035b6e1bb1d219a57bd6465735dbbbd62b183888c331cfa79539d528dbeb9"),
    "results/live-blocked.json": (2207,
        "sha256:ac1b4745819b8824562c779d47b350c82203fab30b079de1f564b1d74422cae4"),
}
_RECORDED_RESULTS_READERS = {
    "artifact-manifest.json": (6650,
        "sha256:8edea99e0a801b6ddaad2c32a1aad40cec0f0e141862d5526dd11d2fe23cd7f0"),
    "freeze-manifest.json": (5001,
        "sha256:285750dc96e4d0e34b6cdd7f050c94b16c27f0b9af742598a33b220876bef758"),
    "metrics.schema.json": (2203,
        "sha256:b6df7c6413ea1c68cdb731a53381dba1e723c0f16be0e52c0414aa39bfbb7767"),
    "verifier_guided_sat/benchmark.py": (6686,
        "sha256:c2676ee3a61ded6fd18475fee769077289cb6ddff2efeeabb7328baadbf12048"),
    "verifier_guided_sat/canonical.py": (1682,
        "sha256:241fdd1d836046383521d1ce868d9753687df1aa42745a80de1f60ff12fc7186"),
    "verifier_guided_sat/independent_validation.py": (9678,
        "sha256:d56bb8fd4bcc9041f59020a705dd9dd36532403e7e470cb990245992e92957a3"),
    "verifier_guided_sat/result_validator.py": (6735,
        "sha256:54539fb0caad6a8ee218e9e05ed12795a70ca25c4159aa6177edb6f237cba3ad"),
    "verifier_guided_sat/vstd_binding.py": (14179,
        "sha256:b0484a2bc039be55560247bd88ab51cb72d228d1b0aae4453ae17c16769b92a3"),
}


def _recorded_results_payload_matches(raw: dict[str, bytes]) -> bool:
    """Validate exact passive evidence, with separate compressed and expanded limits."""
    import gzip

    baseline_path = "results/baseline.json.gz"
    if set(raw) != set(_RECORDED_RESULTS_FILES) | set(_RECORDED_RESULTS_READERS):
        return False
    try:
        if any(len(raw[path]) != size or "sha256:" + sha256(raw[path]).hexdigest() != digest
               for path, (size, digest) in {**_RECORDED_RESULTS_FILES, **_RECORDED_RESULTS_READERS}.items()):
            return False
        manifest = strict_json_loads(raw["artifact-manifest.json"].decode("utf-8"))
        if any(manifest["files"].get(path) != pin for path, (_, pin) in _RECORDED_RESULTS_FILES.items()):
            return False
        with gzip.GzipFile(fileobj=io.BytesIO(raw[baseline_path])) as stream:
            expanded = stream.read(_RECORDED_RESULTS_LENGTH + 1)
        if len(expanded) != _RECORDED_RESULTS_LENGTH:
            return False
        baseline = strict_json_loads(expanded.decode("utf-8"))
        blocked = strict_json_loads(raw["results/live-blocked.json"].decode("utf-8"))
        freeze = strict_json_loads(raw["freeze-manifest.json"].decode("utf-8"))
        return (baseline["status"] == "BASELINE_ONLY_NOT_A_PRIMARY_RESULT"
                and len(baseline["trials"]) == 60
                and all(set(trial) == {"arm", "domain", "instance_id", "metrics", "record"}
                        for trial in baseline["trials"])
                and blocked["status"] == "BLOCKED_NO_REAL_LM_RUNTIME"
                and type(blocked["live_trial_count"]) is int and blocked["live_trial_count"] == 0
                and blocked["trials"] == [] and blocked["freeze_digest"] == freeze["freeze_digest"])
    except (KeyError, TypeError, ValueError, UnicodeError, OSError, EOFError, RecursionError):
        return False


def _registered_recorded_results_absence(owner, row, kind, paths, context, verdict):
    """Bind a reviewed passive benchmark artifact to its native oversized-source refusal."""
    if (kind not in _RECORDED_RESULTS_KINDS or row.get("object_id") != _RECORDED_RESULTS_OWNER
            or value_digest(row) != "sha256:729d7e832d638d3a1954e3febc1c6badef78a784edae8bfa9cc3eac84f7dfae5"
            or paths != {_RECORDED_RESULTS_BASE + path for path in _RECORDED_RESULTS_FILES}):
        return None
    valid = _valid_owner_closure_context(owner, row, kind, paths, context, verdict,
                                         expected_codes=frozenset({"OVERSIZE"}))
    selection = owner._reviewed_artifact_role_selection
    if valid is None or selection is None:
        return None
    root, receipt, consequence = valid
    namespace, represented = selection
    graph = namespace["consequence_graph"]
    if (_RECORDED_RESULTS_OWNER in represented or consequence["graph_digest"] != value_digest(graph)
            or [r for r in namespace["objects"] if r["object_id"] == _RECORDED_RESULTS_OWNER] != [row]
            or any(check["object_id"] == _RECORDED_RESULTS_OWNER for field in ("execution_checks", "instance_checks")
                   for check in namespace.get(field, ()))):
        return None
    pins = {**_RECORDED_RESULTS_FILES, **_RECORDED_RESULTS_READERS}
    entries = {entry["path"]: entry for entry in owner.census["files"]}
    try:
        raw = {}
        for name, (size, digest) in pins.items():
            path = _RECORDED_RESULTS_BASE + name
            entry = entries[path]
            source = root / path
            stat = source.lstat()
            if (entry["provenance"] != "GIT_TRACKED" or entry["git_mode"] != "100644"
                    or context["files"].get(path) != digest or entry["sha256"] != digest
                    or entry["size"] != size or stat.st_size != size or stat.st_nlink != 1
                    or getattr(stat, "st_file_attributes", 0) & 0x400 or source.resolve(strict=True) != source):
                return None
            with source.open("rb") as handle:
                raw[name] = handle.read(size + 1)
        if not _recorded_results_payload_matches(raw):
            return None
    except (KeyError, OSError, TypeError, ValueError):
        return None
    return value_digest({
        "scope": ("Three passive roles of the retained baseline and blocked result records"
                  if kind in {"FINBOT", "MARKET", "ROBOT"} else
                  "Reviewed source boundaries of the retained baseline and blocked result records"),
        "object_id": _RECORDED_RESULTS_OWNER, "owner_row": value_digest(row), "kind": kind,
        "native_refutation_receipt": receipt["receipt_digest"], "graph": consequence["graph_digest"],
        "source_census": owner.report["source_census_digest"], "sources": [
            {"path": _RECORDED_RESULTS_BASE + path, "sha256": pin} for path, (_, pin) in sorted(pins.items())
        ],
    })


def _recorded_proof_row_matches(row: dict[str, Any]) -> bool:
    """Accept exact pinned recorded-proof declarations or live scripts-profile successor."""
    if type(row) is not dict:
        return False
    if value_digest(row) in _RECORDED_PROOF_PINNED_ROWS:
        return True
    from verifier.runtime.namespace_consequences import compiled_classification_reason
    from verifier.runtime.package_original_kind_catalog_scripts_examples import (
        SCRIPT_EXAMPLE_PARTIAL_PROFILE,
    )

    live_digest = SCRIPT_EXAMPLE_PARTIAL_PROFILE.canonical_digest
    if live_digest == _RECORDED_PROOF_0464_SCRIPT_PROFILE:
        return False
    assignments = [
        item
        for item in SCRIPT_EXAMPLE_PARTIAL_PROFILE.assignments
        if item.object_id == _RECORDED_PROOF_OWNER
    ]
    if len(assignments) != 1:
        return False
    assignment = assignments[0]
    decisions = {decision.kind: decision for decision in assignment.decisions}
    if len(decisions) != len(assignment.decisions) or set(decisions) != {"DATA", "RECEIPT"}:
        return False
    classification_cells = row.get("classification")
    if type(classification_cells) is not dict or not {"DATA", "RECEIPT"} <= classification_cells.keys():
        return False
    for kind_name, cell in classification_cells.items():
        if type(cell) is not dict:
            return False
        if kind_name not in {"DATA", "RECEIPT"}:
            reason = cell.get("reason")
            if type(reason) is str and live_digest in reason:
                return False
    normalized_cells = dict(classification_cells)
    head = (
        f"Audited original-kind profile {SCRIPT_EXAMPLE_PARTIAL_PROFILE.profile_id} "
        f"revision {SCRIPT_EXAMPLE_PARTIAL_PROFILE.revision} ("
    )
    tail = f") binds this object and exact owned source set. {assignment.scope_reason} "
    for kind_name in ("DATA", "RECEIPT"):
        decision = decisions[kind_name]
        live_full = f"{head}{live_digest}{tail}{decision.reason}"
        base_full = f"{head}{_RECORDED_PROOF_0464_SCRIPT_PROFILE}{tail}{decision.reason}"
        cell = classification_cells[kind_name]
        if cell.get("reason") != compiled_classification_reason(decision.status, live_full):
            return False
        normalized_cells[kind_name] = {
            **cell,
            "reason": compiled_classification_reason(decision.status, base_full),
        }
    return value_digest({**row, "classification": normalized_cells}) == _RECORDED_PROOF_0464_ROW


def _registered_recorded_proof_role_absence(
        row: dict[str, Any], kind: str, paths: set[str],
        context: dict[str, Any], verdict: Any, observed: dict[str, Any], declaration: dict[str, Any],
        represented_subjects: frozenset[str], assessed_graph: dict[str, Any], source_census_digest: str,
) -> str | None:
    """Replay the bounded role review of one immutable serialized proof fixture.

    The selected host verification entry point reads the pinned receipt and
    envelope as a composite proof and a public threshold statement. Its separate
    generator and self-test have filesystem effects. The fixture retains its
    receipt, measurement, policy, protocol and data obligations. This source
    review carries no execution or cryptographic validity conclusion.
    """
    refutation = classification.refutation
    if (kind not in _RECORDED_PROOF_NONTARGETS or row["object_id"] != _RECORDED_PROOF_OWNER
            or not _recorded_proof_row_matches(row)
            or verdict.status != refutation.UNKNOWN or verdict.code != "SOURCE_UNDECODABLE"):
        return None
    owned = {_RECORDED_PROOF_BASE + name: "sha256:" + digest
             for name, (_, digest) in _RECORDED_PROOF_FILES.items()}
    surfaces = {"file:" + path for path in owned}
    anchors = [{"path": path, "sha256": pin} for path, pin in sorted(owned.items())]
    receipt = verdict.receipt
    if (paths != owned.keys() or set(row["surfaces"]) != surfaces
            or any([item for item in declaration["objects"] if surface in item["surfaces"]] != [row]
                   for surface in surfaces)
            or type(receipt) is not dict or receipt.keys() != refutation.RECEIPT_KEYS
            or receipt["status"] != refutation.CLOSURE_UNKNOWN or receipt["code"] != verdict.code
            or receipt["detail"] != verdict.detail or receipt["kind"] != kind
            or receipt["object_id"] != _RECORDED_PROOF_OWNER
            or receipt["decision_row_digest"] != value_digest(row["classification"][kind])
            or receipt["anchors"] != anchors or receipt["census_digest"] != value_digest(anchors)
            or receipt["mechanism_digest"] != context["mechanism_digest"]
            or receipt["closure_digest"] != refutation.closure_digest(kind)
            or receipt["receipt_digest"] != value_digest({k: v for k, v in receipt.items() if k != "receipt_digest"})):
        return None
    graph = declaration.get("consequence_graph")
    census = observed["census"]
    if (census.get("census_digest") != source_census_digest
            or value_digest({key: value for key, value in census.items() if key != "census_digest"}) != source_census_digest
            or {entry["path"]: entry["sha256"] for entry in census["files"]} != context["files"]
            or graph is None or assessed_graph.get("graph_digest") != value_digest(graph)
            or type(represented_subjects) is not frozenset or _RECORDED_PROOF_OWNER in represented_subjects
            or assessed_graph["reachable_effects"].get(_RECORDED_PROOF_OWNER)
            or assessed_graph["required_kinds"].get(_RECORDED_PROOF_OWNER)
            or any(_RECORDED_PROOF_OWNER in (edge["source"], edge["target"]) for edge in graph["edges"])
            or any(effect["object_id"] == _RECORDED_PROOF_OWNER for effect in graph["effects"])
            or any(check["object_id"] == _RECORDED_PROOF_OWNER for field in ("execution_checks", "instance_checks")
                   for check in declaration.get(field, ()))):
        return None
    found = [surface for surface in observed["surfaces"] if surface["path"] in owned]
    if (len(found) != len(surfaces) or {surface["surface_id"] for surface in found} != surfaces
            or any(surface["form"] != "file" or surface["source_kinds"] or surface["hints"] for surface in found)
            or any(gap["path"] in owned for gap in observed["gaps"])
            or any(link.get("source_path") in owned or link.get("target_path") in owned
                   or link.get("target_surface_id") in surfaces for link in observed["source_import_bindings"])):
        return None
    readers = {_RECORDED_PROOF_BASE + name: "sha256:" + digest
               for name, digest in _RECORDED_PROOF_READERS.items()}
    expected = {**owned, **readers}
    root = context.get("root")
    entries = {entry["path"]: entry for entry in census["files"] if entry["path"] in expected}
    if root is None or entries.keys() != expected.keys():
        return None
    if any(entry["sha256"] != expected[path] or entry["provenance"] != "GIT_TRACKED"
           or entry["git_mode"] != "100644" for path, entry in entries.items()):
        return None
    try:
        source = classification._source_reader(root)
        selected = {}
        for path, pin in expected.items():
            target = root / path
            info = target.lstat()
            if (info.st_nlink != 1 or getattr(info, "st_file_attributes", 0) & 0x400
                    or target.resolve(strict=True) != target):
                return None
            raw = source(path)
            if (len(raw) != info.st_size or len(raw) != entries[path]["size"]
                    or "sha256:" + sha256(raw).hexdigest() != pin):
                return None
            selected[path] = raw
        for name, (size, _) in _RECORDED_PROOF_FILES.items():
            if len(selected[_RECORDED_PROOF_BASE + name]) != size:
                return None
        prefix = _RECORDED_PROOF_BASE + "recorded-proof/"
        binary = selected[prefix + "receipt.msgpack"]
        envelope_text = selected[prefix + "public.json"].decode("utf-8")
        results_text = selected[prefix + "self-test-results.json"].decode("utf-8")
        envelope = strict_json_loads(envelope_text)
        results = strict_json_loads(results_text)
        if (envelope["receipt_sha256"] != sha256(binary).hexdigest()
                or envelope["receipt_size"] != len(binary)
                or envelope["proof_system"] != "risc0-zkvm-3.0.6-composite-stark"
                or len(results) != 10 or not all(value is True for value in results.values())):
            return None
        texts = [(prefix + name, refutation._normalized_for_scan(text)) for name, text in (
            ("public.json", envelope_text), ("self-test-results.json", results_text),
        )]
        if refutation._scan_boundary_references(refutation._CLOSURES[kind], texts) != (
                refutation.CLOSURE_PASS, refutation.PASS_CODE, ""):
            return None
        if classification._closed_effect_blocker(context, None, {path for path, _ in texts}, kind) is not None:
            return None
        recapture = classification._source_reader(root)
        if any(recapture(path) != raw for path, raw in selected.items()):
            return None
    except (KeyError, OSError, TypeError, UnicodeError, ValueError):
        return None
    return value_digest({
        "mechanism": "EXACT_RECORDED_PROOF_ARTIFACT_ROLE_BOUNDARY_V1",
        "kind": kind, "owner": _RECORDED_PROOF_OWNER,
        "declaration": _RECORDED_PROOF_DECLARATION, "owned_artifacts": owned,
        "selected_readers": readers, "graph": assessed_graph["graph_digest"],
        "source_census": source_census_digest,
        "representation_membership": value_digest(sorted(represented_subjects)),
        "classification_mechanism": context["mechanism_digest"],
        "stock_format_refusal": receipt["receipt_digest"],
    })


def accepts_subject(route: dict[str, Any], kind: str) -> bool:
    """Use native kind rules; generic record checks deliberately accept any kind."""
    try:
        current_object_routes.select_current_object_route(semantic_version=route["semantic_version"],
            objective=route["coordinate"], represented_kind=kind)
    except current_object_routes.CurrentObjectRouteRefusal:
        return False
    return True


_CROSSWALK_DOCUMENTARY_OWNER = "vstd-documentation-adjacent-standards-crosswalks"
_CROSSWALK_DOCUMENTARY_KINDS = (
    "ACTOR", "AGENT", "BENCH", "BOT", "COLLECTIVE", "DATA", "ENV", "EVENT",
    "GRAPH", "HARDWARE", "HARNESS", "HUMAN", "HYPER", "IDENTITY", "MODEL", "OWNER",
    "RECEIPT", "ROLE", "SIM", "SPACE", "TIME", "TOKEN", "TRAIN", "VERIFIER",
)


def _collect_static_link_scopes(
        root: Path,
        declarations: dict[str, dict[str, Any]],
        consequence_graph: Any,
        files: dict[str, str],
        reason_selection: Any,
        documentary_selection: Any,
        documentary_catalog: Any,
        census_digest: str,
        *,
        verified_cache: dict[Any, Any] | None = None,
) -> tuple[dict[tuple[str, str], str], dict[str, tuple[str, ...]]]:
    """Independently re-verify declared static-link documentary cohorts on disk."""
    owner_roles: dict[tuple[str, str], str] = {}
    verified: dict[str, tuple[str, ...]] = {}
    decl_scopes = getattr(documentary_catalog, "_DOCUMENT_POLICY_DECLARATIVE_SCOPES", {})
    allowed_checks = getattr(
        documentary_catalog, "_STATIC_LINK_CHECKS", frozenset({"static_markdown_links"}),
    )
    verify_dispatch = getattr(documentary_catalog, "_verify_declarative_link_check", None)
    for scope, cfg in decl_scopes.items():
        link_check = cfg.get("link_check")
        if link_check not in allowed_checks:
            continue
        role_keys = tuple(documentary_catalog.document_policy_role_keys(scope))
        for owner, kind in role_keys:
            owner_roles[(owner, kind)] = scope
        if reason_selection is None or not documentary_catalog.retained_document_policy_selected(declarations, scope):
            continue
        try:
            record = documentary_catalog._document_policy_record(scope)
            ok_link = (
                verify_dispatch(link_check, root, files, record, verified_cache=verified_cache)
                if callable(verify_dispatch)
                else documentary_catalog._verify_static_link_scope(root, files, record, verified_cache=verified_cache)
            )
            if not ok_link:
                continue
            sel_ns = documentary_selection[0] if documentary_selection is not None else None
            answers = documentary_catalog.compile_document_policy_denials(
                root, declarations, files, consequence_graph, reason_selection,
                scope=scope, selection_namespace=sel_ns,
            )
            expected = {
                owner: {
                    kind: declarations.get(owner, {}).get("classification", {}).get(kind)
                    for kind in record["role_boundaries"]
                }
                for owner in record["owned"]
            }
            if answers == expected:
                verified[scope] = (
                    documentary_catalog.document_policy_cohort_seal(scope),
                    value_digest([declarations[o] for o in sorted(record["owned"])]),
                    value_digest(consequence_graph),
                    census_digest,
                    reason_selection.authority.get("sha256"),
                )
        except (AttributeError, KeyError, OSError, ValueError):
            pass
    return owner_roles, verified


_STATIC_ACTUATOR_BOUNDARY_OWNERS = frozenset({
    "vstd-package-polish-assets",
    "vstd-repository-admission-assets",
})
_HARDWARE_CLI_CLOSURE_OWNERS = frozenset({
    "vstd-hardware-receipt-assessor",
    "vstd-virtual-firmware-probe-harness",
})
_FORBIDDEN_DYNAMIC_CALLS = frozenset({
    "eval", "exec", "compile", "__import__", "getattr", "setattr",
    "delattr", "globals", "locals", "vars", "import_module",
})
_POLISH_ACTUATOR_CLAUSES: tuple[tuple[str, str], ...] = (
    (
        "adapter does not actuate hardware, submit orders or move money.",
        "adapter does not         hardware, submit orders or move money.",
    ),
    (
        "The retained engine never actuates hardware, submits an order or moves money.",
        "The retained engine never          hardware, submits an order or moves money.",
    ),
)
_ADMISSION_SCHEMA_RELATION_LINE = (
    '"relation": {"enum": ["influences", "embodies", "controls", "actuates", "decides"]}',
    '"relation": {"enum": ["influences", "embodies", "controls", "        ", "decides"]}',
)
_EXTENSIBLE_NAMESPACE_CLAUSES: tuple[tuple[str, str], ...] = (
    (
        "- `actuates`: a CONTROLLER commands an ACTUATOR.",
        "- `        `: a CONTROLLER commands an ACTUATOR.",
    ),
    (
        "controls/actuates\nchains to physical endpoints. Cutting controls and actuates edges separately",
        "controls/        \nchains to physical endpoints. Cutting controls and          edges separately",
    ),
    (
        "boundary `controls` the hardware CLI protocol, which `actuates` the accelerator",
        "boundary `controls` the hardware CLI protocol, which `        ` the accelerator",
    ),
    (
        "controls/actuates route and the endpoint's source-established ACTUATOR evidence,",
        "controls/         route and the endpoint's source-established ACTUATOR evidence,",
    ),
)


def _valid_owner_closure_context(
        owner: "KindRequirements",
        row: dict[str, Any],
        kind: str,
        paths: set[str],
        context: dict[str, Any],
        verdict: Any,
        *,
        expected_codes: frozenset[str],
) -> tuple[Path, dict[str, Any], dict[str, Any]] | None:
    """Validate surface completeness, census integrity, graph isolation, and receipt signature."""
    object_id = row.get("object_id")
    surfaces = row.get("surfaces")
    if type(object_id) is not str or type(surfaces) is not list or not surfaces:
        return None
    discovered_paths = owner._discovered_surface_paths
    if not all(surface in discovered_paths for surface in surfaces):
        return None
    if not paths or {discovered_paths[surface] for surface in surfaces} != paths:
        return None
    files_map = context.get("files")
    if type(files_map) is not dict or not files_map or not (paths <= files_map.keys()):
        return None
    if owner.report.get("discovery_gaps"):
        return None
    consequence = owner.report.get("consequence_graph", {})
    if (consequence.get("required_kinds", {}).get(object_id)
            or consequence.get("reachable_effects", {}).get(object_id)):
        return None
    graph_input = getattr(owner, "_runtime_marker_graph", None)
    if graph_input is not None:
        if (any(object_id in (edge.get("source"), edge.get("target")) for edge in graph_input.get("edges", ()))
                or any(item.get("object_id") == object_id for item in graph_input.get("effects", ()))):
            return None
    if (getattr(owner, "execution_mechanisms", None) or {}).get(object_id):
        return None
    observed = getattr(owner, "observed", None)
    if observed is not None:
        if any(gap.get("path") in paths for gap in observed.get("gaps", ())):
            return None
        if {entry["path"]: entry["sha256"] for entry in observed["census"]["files"]} != files_map:
            return None
    if verdict.status != classification.refutation.UNKNOWN or verdict.code not in expected_codes:
        return None
    receipt = verdict.receipt
    if (type(receipt) is not dict or receipt.keys() != classification.refutation.RECEIPT_KEYS
            or receipt["object_id"] != object_id or receipt["kind"] != kind
            or receipt["decision_row_digest"] != value_digest(row["classification"][kind])
            or receipt["mechanism_digest"] != context["mechanism_digest"]
            or receipt["closure_digest"] != classification.refutation.closure_digest(kind)
            or receipt["receipt_digest"] != value_digest({k: v for k, v in receipt.items() if k != "receipt_digest"})):
        return None
    if verdict.code == "CLOSED_EFFECT_AUDIT_NOT_CLOSED":
        if (receipt["status"] != classification.refutation.CLOSURE_PASS
                or receipt["code"] != classification.refutation.PASS_CODE or receipt["detail"] != ""):
            return None
    elif verdict.code == classification.refutation.REFERENCE_CODE:
        if (receipt["status"] != classification.refutation.CLOSURE_FAIL
                or (receipt["code"], receipt["detail"]) != (verdict.code, verdict.detail)):
            return None
    else:
        if (receipt["status"] != classification.refutation.CLOSURE_UNKNOWN
                or (receipt["code"], receipt["detail"]) != (verdict.code, verdict.detail)):
            return None
    root = getattr(owner, "root", None) or context.get("root")
    if root is None:
        return None
    return Path(root).resolve(strict=True), receipt, consequence


def _mask_single_clauses(text: str, replacements: tuple[tuple[str, str], ...]) -> str | None:
    """Replace each exact audited clause once without altering line boundaries."""
    updated = text
    for old, new in replacements:
        if len(old) != len(new) or updated.count(old) != 1:
            return None
        updated = updated.replace(old, new, 1)
    return updated


def _registered_static_actuator_boundary_absence(
        owner: "KindRequirements",
        row: dict[str, Any],
        kind: str,
        paths: set[str],
        context: dict[str, Any],
        verdict: Any,
) -> str | None:
    """Verify negated actuator clauses on static polish and admission documentation cohorts."""
    object_id = row.get("object_id")
    if object_id not in _STATIC_ACTUATOR_BOUNDARY_OWNERS or kind != "ACTUATOR":
        return None
    if not all(path.endswith((".md", ".json")) for path in paths):
        return None
    if classification._closed_effect_blocker(context, None, paths, kind) is not None:
        return None
    validated = _valid_owner_closure_context(
        owner, row, kind, paths, context, verdict,
        expected_codes=frozenset({classification.refutation.REFERENCE_CODE}),
    )
    if validated is None:
        return None
    root, receipt, _ = validated
    observed = getattr(owner, "observed", None)
    if observed is not None:
        surfaces = set(row["surfaces"])
        if any(
            link.get("source_path") in paths or link.get("target_path") in paths
            or link.get("surface_id") in surfaces or link.get("target_surface_id") in surfaces
            for field in ("source_import_bindings", "export_bindings", "markup_code_references")
            for link in observed.get(field, ())
        ):
            return None
    reader = classification._source_reader(root)
    loaded: dict[str, bytes] = {}
    masked_pairs: list[tuple[str, str]] = []
    file_digests: dict[str, str] = {}
    try:
        for rel in sorted(paths):
            expected_digest = context["files"].get(rel)
            candidate = root.joinpath(*rel.split("/"))
            if (expected_digest is None or candidate.is_symlink()
                    or not candidate.resolve(strict=True).is_relative_to(root)
                    or not candidate.is_file() or candidate.lstat().st_nlink != 1):
                return None
            raw = reader(rel)
            if "sha256:" + sha256(raw).hexdigest() != expected_digest:
                return None
            loaded[rel] = raw
            file_digests[rel] = expected_digest
            text = raw.decode("utf-8", "strict")
            if object_id == "vstd-package-polish-assets" and rel == "src/verifier/standard/PACKAGE_POLISH.md":
                masked = _mask_single_clauses(text, _POLISH_ACTUATOR_CLAUSES)
                if masked is None:
                    return None
                text = masked
            elif (object_id == "vstd-repository-admission-assets"
                  and rel == "src/verifier/schemas/verifier-objects-manifest-2.schema.json"):
                parsed_schema = strict_json_loads(text)
                relation = parsed_schema.get("$defs", {}).get("consequence_edge", {}).get("properties", {}).get("relation")
                if relation != {"enum": ["influences", "embodies", "controls", "actuates", "decides"]}:
                    return None
                masked = _mask_single_clauses(text, (_ADMISSION_SCHEMA_RELATION_LINE,))
                if masked is None:
                    return None
                text = masked
            elif (object_id == "vstd-repository-admission-assets"
                  and rel == "src/verifier/standard/EXTENSIBLE_NAMESPACE.md"):
                masked = _mask_single_clauses(text, _EXTENSIBLE_NAMESPACE_CLAUSES)
                if masked is None:
                    return None
                text = masked
            masked_pairs.append((rel, text))
        if any(reader(rel) != raw or root.joinpath(*rel.split("/")).lstat().st_nlink != 1
               for rel, raw in loaded.items()):
            return None
    except (OSError, TypeError, UnicodeDecodeError, ValueError):
        return None
    outcome = classification.refutation._scan_boundary_references(
        classification.refutation._CLOSURES[kind], masked_pairs,
    )
    if outcome != (classification.refutation.CLOSURE_PASS, classification.refutation.PASS_CODE, ""):
        return None
    return value_digest({
        "mechanism": "static-actuator-boundary-clause-scan-v1",
        "object_id": object_id,
        "kind": kind,
        "files": file_digests,
        "source_census": owner.report.get("source_census_digest"),
        "stock_lexical_receipt": receipt["receipt_digest"],
        "projected_lexical_result": list(outcome),
    })


def _verify_dynamic_importlib_closure(
        root: Path,
        sorted_paths: tuple[str, ...],
        files: dict[str, str],
        screen: Any,
        *,
        verdict_code: str | None = None,
) -> bool:
    """Permit dynamic-feature refutation only for audited package resource or lazy-export sites."""
    if screen.open_sites or screen.blockers:
        return False
    enum_hosts = {site_path for site_path, _, _, _ in screen.enumerated_sites}
    if any(klass != "bounded_lazy_loader" for _, _, klass, _ in screen.enumerated_sites):
        return False
    if enum_hosts - {"src/verifier/__init__.py"}:
        return False
    owned = set(sorted_paths)
    dynamic_owned = owned & {"src/verifier/domains/catalog.py", "src/verifier/__init__.py"}
    if verdict_code == "DYNAMIC_FEATURE_PRESENT" and owned != dynamic_owned:
        return False
    if not dynamic_owned and not enum_hosts:
        return False
    if "src/verifier/domains/catalog.py" in owned:
        if owned != {"src/verifier/domains/catalog.py"}:
            return False
        raw = (root / "src/verifier/domains/catalog.py").read_bytes()
        tree = ast.parse(raw, filename="src/verifier/domains/catalog.py")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and any(a.name == "importlib" or a.name.startswith("importlib.") for a in node.names):
                return False
            if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "importlib":
                if node.level != 0 or node.module != "importlib.resources":
                    return False
                if [(a.name, a.asname) for a in node.names] != [("files", None)]:
                    return False
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in _FORBIDDEN_DYNAMIC_CALLS:
                    return False
                if isinstance(func, ast.Attribute) and func.attr == "import_module":
                    return False
            if isinstance(node, ast.Attribute) and node.attr in {"__dict__", "__globals__", "__builtins__"}:
                return False
    if "src/verifier/__init__.py" in owned or "src/verifier/__init__.py" in enum_hosts:
        if "src/verifier/__init__.py" in owned and owned != {"src/verifier/__init__.py"}:
            return False
        raw = (root / "src/verifier/__init__.py").read_bytes()
        tree = ast.parse(raw, filename="src/verifier/__init__.py")
        lazy_exports: ast.Dict | None = None
        getattr_fn: ast.FunctionDef | None = None
        dir_fn: ast.FunctionDef | None = None
        for stmt in tree.body:
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name) and stmt.targets[0].id == "_LAZY_EXPORTS"
                    and isinstance(stmt.value, ast.Dict)):
                lazy_exports = stmt.value
            if isinstance(stmt, ast.FunctionDef) and stmt.name == "__getattr__":
                getattr_fn = stmt
            if isinstance(stmt, ast.FunctionDef) and stmt.name == "__dir__":
                dir_fn = stmt
        if lazy_exports is None or not lazy_exports.keys or getattr_fn is None or dir_fn is None:
            return False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and any(a.name.split(".")[0] == "importlib" for a in node.names):
                return False
            if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "importlib":
                if node.level != 0 or node.module != "importlib":
                    return False
                if [(a.name, a.asname) for a in node.names] != [("import_module", None)]:
                    return False
        for key_node, val_node in zip(lazy_exports.keys, lazy_exports.values):
            if (not isinstance(key_node, ast.Constant) or type(key_node.value) is not str
                    or not isinstance(val_node, ast.Tuple) or len(val_node.elts) != 2):
                return False
            mod_node, attr_node = val_node.elts
            if (not isinstance(mod_node, ast.Constant) or type(mod_node.value) is not str
                    or not isinstance(attr_node, ast.Constant) or type(attr_node.value) is not str):
                return False
            if not mod_node.value.startswith("verifier."):
                return False
            base = "src/" + mod_node.value.replace(".", "/")
            if (base + ".py") not in files and (base + "/__init__.py") not in files:
                return False
        getattr_ids = {id(n) for n in ast.walk(getattr_fn)}
        dir_ids = {id(n) for n in ast.walk(dir_fn)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in {"__dict__", "__globals__", "__builtins__"}:
                return False
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in _FORBIDDEN_DYNAMIC_CALLS:
                    in_getattr = id(node) in getattr_ids and func.id in {"getattr", "import_module", "globals"}
                    in_dir = id(node) in dir_ids and func.id == "globals"
                    if not (in_getattr or in_dir):
                        return False
                elif isinstance(func, ast.Attribute) and func.attr == "import_module":
                    return False
    return True


def _sc_verify_pinned_file(
    owner: Any,
    root: Path,
    rel: str,
    expected_digest: str,
    *,
    check_nlink: bool = False,
) -> bool:
    """Confirm ``rel`` is a regular in-root file matching ``expected_digest``."""
    target = root.joinpath(*rel.split("/"))
    try:
        info = target.lstat()
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode) or (check_nlink and info.st_nlink != 1):
        return False
    stamp = (
        info.st_mode, info.st_dev, info.st_ino, info.st_size,
        info.st_mtime_ns, info.st_ctime_ns,
    )
    cache = getattr(owner, "_verified_pinned_file_cache", None)
    key = (str(root), rel, expected_digest, check_nlink)
    if cache is not None and cache.get(key) == stamp:
        return True
    try:
        if (target.is_symlink() or not target.resolve(strict=True).is_relative_to(root)
                or not target.is_file()):
            return False
        raw = target.read_bytes()
    except OSError:
        return False
    if "sha256:" + sha256(raw).hexdigest() != expected_digest:
        return False
    if cache is not None:
        cache[key] = stamp
    return True


def _closed_python_screen_absence(
        owner: "KindRequirements",
        row: dict[str, Any],
        kind: str,
        paths: set[str],
        context: dict[str, Any],
        verdict: Any,
) -> str | None:
    """Verify pure-Python DOES_NOT_APPLY claims via transitive closed-surface screening."""
    if not paths or not all(path.endswith(".py") for path in paths):
        return None
    validated = _valid_owner_closure_context(
        owner, row, kind, paths, context, verdict,
        expected_codes=frozenset({"CLOSED_EFFECT_AUDIT_NOT_CLOSED", "DYNAMIC_FEATURE_PRESENT"}),
    )
    if validated is None:
        return None
    root, receipt, _ = validated
    from verifier.runtime import package_semantic_review_records as records_review

    sorted_paths = tuple(sorted(paths))
    cache = getattr(owner, "_closed_surface_screen_cache", None)
    if cache is None:
        cache = {}
        owner._closed_surface_screen_cache = cache
    screen = cache.get(sorted_paths)
    if screen is None:
        screen = records_review.closed_surface_screen(root, sorted_paths)
        cache[sorted_paths] = screen
    if screen.status != "CLOSED" or records_review.screen_blocks(screen, kind):
        return None
    closure_map = dict(screen.closure)
    if any(rel not in closure_map for rel in sorted_paths):
        return None
    for rel, digest in screen.closure:
        if context["files"].get(rel) != digest:
            return None
        if not _sc_verify_pinned_file(owner, root, rel, digest):
            return None
    if verdict.code == "DYNAMIC_FEATURE_PRESENT" or screen.enumerated_sites:
        if not _verify_dynamic_importlib_closure(
            root, sorted_paths, context["files"], screen, verdict_code=verdict.code,
        ):
            return None
    if not _sc_screen_closure_sound(
        root, screen.closure, kind, records_review._PRIVATE_CALLABLE_NAMES,
    ):
        return None
    return value_digest({
        "mechanism": "closed-python-surface-screen-v1",
        "object_id": row["object_id"],
        "kind": kind,
        "closure": list(screen.closure),
        "enumerated_sites": list(screen.enumerated_sites),
        "source_census": owner.report.get("source_census_digest"),
        "stock_receipt": receipt["receipt_digest"],
    })


def _hardware_cli_closure_absence(
        owner: "KindRequirements",
        row: dict[str, Any],
        kind: str,
        paths: set[str],
        context: dict[str, Any],
        verdict: Any,
) -> str | None:
    """Verify reviewed hardware command-line interface (CLI) claims via abstract syntax tree (AST) closure."""
    object_id = row.get("object_id")
    if object_id not in _HARDWARE_CLI_CLOSURE_OWNERS or not paths or not all(path.endswith(".py") for path in paths):
        return None
    validated = _valid_owner_closure_context(
        owner, row, kind, paths, context, verdict,
        expected_codes=frozenset({"CLOSED_EFFECT_AUDIT_NOT_CLOSED"}),
    )
    if validated is None:
        return None
    root, receipt, _ = validated
    from verifier.runtime import package_semantic_review_hardware_cli as hardware_cli_review

    sorted_paths = tuple(sorted(paths))
    cache = getattr(owner, "_hardware_cli_closure_cache", None)
    if cache is None:
        cache = {}
        owner._hardware_cli_closure_cache = cache
    closure = cache.get(sorted_paths)
    if closure is None or not hardware_cli_review._closure_is_current(root, closure):
        closure = hardware_cli_review._owner_closure(root, sorted_paths)
        cache[sorted_paths] = closure
    if closure.status != "CLOSED" or not hardware_cli_review._dne_allowed(kind, closure):
        return None
    if not hardware_cli_review._closure_is_current(root, closure):
        return None
    if any(context["files"].get(rel) != digest or root.joinpath(*rel.split("/")).is_symlink()
           for rel, digest in closure.files):
        return None
    if any(rel in context["files"] for rel in closure.absent):
        return None
    return value_digest({
        "mechanism": "hardware-cli-call-graph-closure-v1",
        "object_id": object_id,
        "kind": kind,
        "fingerprint": closure.fingerprint,
        "effects": sorted(closure.effects),
        "source_census": owner.report.get("source_census_digest"),
        "stock_receipt": receipt["receipt_digest"],
    })


_SYMBOL_CLOSURE_DUNDER_DYNAMIC = frozenset({
    "__dict__", "__globals__", "__builtins__", "__subclasses__",
    "__bases__", "__mro__", "__code__", "__closure__",
    "__getattribute__", "__setattr__", "__delattr__", "__import__",
    "__loader__", "__spec__",
})
_SYMBOL_CLOSURE_DYNAMIC_DOTTED = frozenset({
    "sys.modules", "sys._getframe", "inspect.currentframe", "inspect.stack",
    "inspect.get_annotations", "typing.get_type_hints", "builtins",
})
_SYMBOL_CLOSURE_OS_STAT_CONSTANTS = {
    "stat": frozenset({"FILE_ATTRIBUTE_REPARSE_POINT"}),
    "os": frozenset({"O_BINARY", "O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK"}),
}
_SYMBOL_CLOSURE_STAT_REPARSE_DEFAULT = 0x400
_SYMBOL_CLOSURE_PKG_ROOTS: tuple[tuple[str, str], ...] = (
    ("src/", "verifier"),
    ("experiments/verifier_guided_sat/", "verifier_guided_sat"),
)
_SYMBOL_CLOSURE_STATE_KINDS = frozenset({
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "ROBOT", "TRANSACTION",
})
_SYMBOL_CLOSURE_MUTATORS = frozenset({
    "append", "extend", "insert", "add", "update", "pop", "popitem",
    "remove", "discard", "clear", "setdefault", "sort", "reverse",
})
_SYMBOL_CLOSURE_CONTAINER_BUILDERS = frozenset({
    "dict", "list", "set", "defaultdict", "OrderedDict", "Counter", "deque",
})
_SYMBOL_CLOSURE_MOD_CACHE: dict[tuple[str, str], dict[str, Any]] = {}


def _sc_dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return None
    parts.append(cur.id)
    return ".".join(reversed(parts))


def _sc_is_type_checking(test: ast.AST) -> bool:
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _sc_dotted_of_rel(rel: str) -> str | None:
    if not rel.endswith(".py"):
        return None
    for prefix, top_pkg in _SYMBOL_CLOSURE_PKG_ROOTS:
        if rel.startswith(prefix):
            parts = rel[len(prefix):-3].split("/")
            if not parts or parts[0] != top_pkg:
                return None
            if parts[-1] == "__init__":
                parts = parts[:-1]
            return ".".join(parts) if parts else None
    return None


def _sc_rel_target(rel: str, level: int, module: str) -> str | None:
    if not rel.endswith(".py"):
        return None
    for prefix, top_pkg in _SYMBOL_CLOSURE_PKG_ROOTS:
        if rel.startswith(prefix):
            sub = rel[len(prefix):-3].split("/")
            if not sub or sub[0] != top_pkg:
                return None
            pkg = sub[:-1]
            if level > len(pkg):
                return None
            base = pkg[:len(pkg) - (level - 1)]
            if not base or base[0] != top_pkg:
                return None
            parts = base + ([module] if module else [])
            return ".".join(parts) if parts else None
    return None


def _sc_is_frozen_dataclass(cls: ast.ClassDef) -> bool:
    for dec in cls.decorator_list:
        if isinstance(dec, ast.Call) and _sc_dotted(dec.func) in {"dataclass", "dataclasses.dataclass"}:
            if any(
                kw.arg == "frozen" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in dec.keywords
            ):
                return True
    return False


_SC_FORBIDDEN_ATTR_HOOKS = frozenset({
    "__dict__", "__getattr__", "__getattribute__", "__setattr__", "__delattr__",
})


def _sc_has_custom_attr_hooks(cls: ast.ClassDef) -> bool:
    for member in cls.body:
        if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and member.name in _SC_FORBIDDEN_ATTR_HOOKS:
            return True
        if isinstance(member, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id in _SC_FORBIDDEN_ATTR_HOOKS for t in member.targets):
                return True
        elif isinstance(member, (ast.AnnAssign, ast.AugAssign)) and isinstance(member.target, ast.Name):
            if member.target.id in _SC_FORBIDDEN_ATTR_HOOKS:
                return True
    return False


def _sc_is_clean_frozen_dc_node(cls: ast.ClassDef) -> bool:
    return not cls.keywords and _sc_is_frozen_dataclass(cls) and not _sc_has_custom_attr_hooks(cls)


def _sc_dataclass_fields(cls: ast.ClassDef) -> frozenset[str]:
    return frozenset(
        stmt.target.id for stmt in cls.body
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
    )


def _sc_has_future_annotations(tree: ast.Module) -> bool:
    for stmt in tree.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and type(stmt.value.value) is str:
            continue
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
            if any(alias.name == "annotations" for alias in stmt.names):
                return True
            continue
        break
    return False


def _sc_is_plain_typevar_call(node: ast.AST, aliases: dict[str, str] | None) -> bool:
    if not isinstance(node, ast.Call) or not aliases:
        return False
    dotted = _sc_dotted(node.func)
    if dotted is None:
        return False
    head, _, rest = dotted.partition(".")
    resolved = (aliases[head] + ("." + rest if rest else "")) if head in aliases else dotted
    if resolved not in {"typing.TypeVar", "typing.ParamSpec", "typing.TypeVarTuple"}:
        return False
    for arg in (*node.args, *(kw.value for kw in node.keywords)):
        if any(isinstance(sub, ast.Call) for sub in ast.walk(arg)):
            return False
    return True


def _sc_class_header_nodes(
    cls: ast.ClassDef,
    *,
    skip_annotations: bool = False,
    include_bases: bool = True,
    aliases: dict[str, str] | None = None,
) -> list[ast.AST]:
    out: list[ast.AST] = []
    base_nodes: list[ast.AST] = []
    if include_bases:
        base_nodes = list(cls.bases)
    else:
        for base in cls.bases:
            if _sc_dotted(base) is None:
                base_nodes.append(base)
    stack: list[ast.AST] = base_nodes + list(cls.keywords) + list(cls.decorator_list)
    for stmt in cls.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend(stmt.decorator_list + stmt.args.defaults)
            stack.extend(d for d in stmt.args.kw_defaults if d is not None)
            if not skip_annotations:
                for arg in (*stmt.args.posonlyargs, *stmt.args.args, *stmt.args.kwonlyargs):
                    if arg.annotation is not None:
                        stack.append(arg.annotation)
                if stmt.args.vararg is not None and stmt.args.vararg.annotation is not None:
                    stack.append(stmt.args.vararg.annotation)
                if stmt.args.kwarg is not None and stmt.args.kwarg.annotation is not None:
                    stack.append(stmt.args.kwarg.annotation)
                if stmt.returns is not None:
                    stack.append(stmt.returns)
        elif isinstance(stmt, ast.AnnAssign) and skip_annotations:
            stack.append(stmt.target)
            if stmt.value is not None:
                stack.append(stmt.value)
        else:
            stack.append(stmt)
    while stack:
        node = stack.pop()
        out.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(node, ast.AnnAssign) and skip_annotations:
            stack.append(node.target)
            if node.value is not None:
                stack.append(node.value)
        elif _sc_is_plain_typevar_call(node, aliases):
            continue
        elif isinstance(node, ast.If) and _sc_is_type_checking(node.test):
            stack.extend(node.orelse)
        else:
            stack.extend(ast.iter_child_nodes(node))
    return out


def _sc_exec_nodes(
    tree: ast.Module,
    *,
    skip_annotations: bool = False,
    include_bases: bool = True,
    aliases: dict[str, str] | None = None,
) -> list[ast.AST]:
    out: list[ast.AST] = []
    stack: list[ast.AST] = list(tree.body)
    while stack:
        node = stack.pop()
        out.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend(node.decorator_list + node.args.defaults)
            stack.extend(d for d in node.args.kw_defaults if d is not None)
            if not skip_annotations:
                for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                    if arg.annotation is not None:
                        stack.append(arg.annotation)
                if node.args.vararg is not None and node.args.vararg.annotation is not None:
                    stack.append(node.args.vararg.annotation)
                if node.args.kwarg is not None and node.args.kwarg.annotation is not None:
                    stack.append(node.args.kwarg.annotation)
                if node.returns is not None:
                    stack.append(node.returns)
        elif isinstance(node, ast.ClassDef):
            stack.extend(
                _sc_class_header_nodes(
                    node, skip_annotations=skip_annotations, include_bases=include_bases, aliases=aliases,
                )
            )
        elif isinstance(node, ast.AnnAssign) and skip_annotations:
            stack.append(node.target)
            if node.value is not None:
                stack.append(node.value)
        elif _sc_is_plain_typevar_call(node, aliases):
            continue
        elif isinstance(node, ast.Lambda):
            stack.extend(node.args.defaults)
            stack.extend(d for d in node.args.kw_defaults if d is not None)
        elif isinstance(node, ast.If) and _sc_is_type_checking(node.test):
            stack.extend(node.orelse)
        else:
            stack.extend(ast.iter_child_nodes(node))
    return out


def _sc_walk_body(root_node: ast.AST, *, skip_annotations: bool = False) -> list[ast.AST]:
    if not skip_annotations:
        return list(ast.walk(root_node))
    out: list[ast.AST] = []
    stack: list[ast.AST] = [root_node]
    while stack:
        node = stack.pop()
        out.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend(node.decorator_list + node.args.defaults)
            stack.extend(d for d in node.args.kw_defaults if d is not None)
            stack.extend(node.body)
        elif isinstance(node, ast.AnnAssign):
            stack.append(node.target)
            if node.value is not None:
                stack.append(node.value)
        elif isinstance(node, ast.If) and _sc_is_type_checking(node.test):
            stack.extend(node.orelse)
        else:
            stack.extend(ast.iter_child_nodes(node))
    return out


def _sc_load_module(root: Path, rel: str, expected_digest: str, private_callables: frozenset[str]) -> dict[str, Any] | None:
    cache_key = (rel, expected_digest)
    cached = _SYMBOL_CLOSURE_MOD_CACHE.get(cache_key)
    if cached is not None:
        return cached
    target = root.joinpath(*rel.split("/"))
    try:
        if target.is_symlink() or not target.resolve(strict=True).is_relative_to(root) or not target.is_file():
            return None
        raw = target.read_bytes()
    except OSError:
        return None
    if "sha256:" + sha256(raw).hexdigest() != expected_digest:
        return None
    try:
        tree = ast.parse(raw.decode("utf-8"), filename=rel)
    except (UnicodeDecodeError, SyntaxError, ValueError):
        return None
    aliases: dict[str, str] = {}
    toplevel: dict[str, ast.AST] = {}
    methods: dict[str, list[tuple[str, ast.ClassDef, ast.AST]]] = {}
    module_containers: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            toplevel[stmt.name] = stmt
            if isinstance(stmt, ast.ClassDef):
                for member in stmt.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        methods.setdefault(member.name, []).append((rel, stmt, member))
        elif isinstance(stmt, ast.Assign):
            if isinstance(stmt.value, (ast.Dict, ast.List, ast.Set)) or (
                isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Name)
                and stmt.value.func.id in _SYMBOL_CLOSURE_CONTAINER_BUILDERS
            ):
                module_containers.update(t.id for t in stmt.targets if isinstance(t, ast.Name))
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            if isinstance(stmt.value, (ast.Dict, ast.List, ast.Set)) or (
                isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Name)
                and stmt.value.func.id in _SYMBOL_CLOSURE_CONTAINER_BUILDERS
            ):
                module_containers.add(stmt.target.id)
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.If) and _sc_is_type_checking(node.test):
            stack.extend(node.orelse)
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom):
            target_mod = _sc_rel_target(rel, node.level, node.module or "") if node.level else (node.module or "")
            if target_mod:
                for alias in node.names:
                    if alias.name != "*":
                        aliases[alias.asname or alias.name] = target_mod + "." + alias.name
        else:
            stack.extend(ast.iter_child_nodes(node))
    stored_callables: set[str] = set()
    for fn_node in ast.walk(tree):
        if not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fn_params = {arg.arg for arg in fn_node.args.args} - private_callables
        for assign in ast.walk(fn_node):
            if (isinstance(assign, ast.Assign) and isinstance(assign.value, ast.Name)
                    and assign.value.id in fn_params):
                for assign_target in assign.targets:
                    if (isinstance(assign_target, ast.Attribute)
                            and isinstance(assign_target.value, ast.Name)
                            and assign_target.value.id == "self"):
                        stored_callables.add(assign_target.attr)
    info = {
        "tree": tree,
        "digest": expected_digest,
        "aliases": aliases,
        "toplevel": toplevel,
        "methods": methods,
        "module_containers": frozenset(module_containers),
        "stored_callables": frozenset(stored_callables),
        "future_annotations": _sc_has_future_annotations(tree),
    }
    _SYMBOL_CLOSURE_MOD_CACHE[cache_key] = info
    return info


def _sc_collect_safe_sites(
    root_node: ast.AST,
    cls_node: ast.ClassDef | None,
    fn_name: str,
    top_map: dict[str, ast.AST],
    aliases: dict[str, str],
    is_bundled_frozen_dc: Any = None,
    resolve_bundled_module_getter: Any = None,
    is_safe_bundled_module_attr: Any = None,
    is_proven_enum_field_return: Any = None,
    tree: ast.Module | None = None,
    is_clean_plain_bundled_cls: Any = None,
    bundled_frozen_dc_fields: Any = None,
    module_containers: frozenset[str] = frozenset(),
) -> tuple[set[int], set[int], set[int]]:
    """Identify only narrow, explicitly audited non-dynamic field or constant accesses."""
    safe_set: set[int] = set()
    safe_get: set[int] = set()
    safe_enum: set[int] = set()
    store_counts: dict[str, int] = {}
    all_param_names: set[str] = set()
    for sub in ast.walk(root_node):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, (ast.Store, ast.Del)):
            store_counts[sub.id] = store_counts.get(sub.id, 0) + 1
        elif isinstance(sub, ast.ExceptHandler) and isinstance(sub.name, str):
            store_counts[sub.name] = store_counts.get(sub.name, 0) + 1
        elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and sub is not root_node:
            store_counts[sub.name] = store_counts.get(sub.name, 0) + 1
        elif isinstance(sub, (ast.Import, ast.ImportFrom)):
            for imp_alias in sub.names:
                bname = imp_alias.asname or imp_alias.name.split(".")[0]
                store_counts[bname] = store_counts.get(bname, 0) + 1
        elif isinstance(sub, (ast.Global, ast.Nonlocal)):
            for gname in sub.names:
                store_counts[gname] = store_counts.get(gname, 0) + 1
        elif isinstance(sub, (ast.MatchAs, ast.MatchStar)) and isinstance(sub.name, str):
            store_counts[sub.name] = store_counts.get(sub.name, 0) + 1
        elif isinstance(sub, ast.MatchMapping) and isinstance(sub.rest, str):
            store_counts[sub.rest] = store_counts.get(sub.rest, 0) + 1
        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            arg_spec = sub.args
            all_param_names.update(
                a.arg for a in (*arg_spec.posonlyargs, *arg_spec.args, *arg_spec.kwonlyargs)
            )
            if arg_spec.vararg is not None:
                all_param_names.add(arg_spec.vararg.arg)
            if arg_spec.kwarg is not None:
                all_param_names.add(arg_spec.kwarg.arg)

    def _unshadowed(name: str) -> bool:
        return (
            name not in aliases
            and name not in top_map
            and name not in all_param_names
            and store_counts.get(name, 0) == 0
            and (tree is None or not _sc_name_rebound_at_module_level(tree, name))
        )

    stat_result_vars: set[str] = set()
    if isinstance(root_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for arg in (*root_node.args.posonlyargs, *root_node.args.args, *root_node.args.kwonlyargs):
            if (arg.annotation is not None and _sc_dotted(arg.annotation) in {"os.stat_result", "stat_result"}
                    and store_counts.get(arg.arg, 0) == 0):
                stat_result_vars.add(arg.arg)
    for sub in ast.walk(root_node):
        if (isinstance(sub, ast.Assign) and len(sub.targets) == 1
                and isinstance(sub.targets[0], ast.Name) and store_counts.get(sub.targets[0].id, 0) == 1
                and isinstance(sub.value, ast.Call) and not sub.value.args and not sub.value.keywords
                and isinstance(sub.value.func, ast.Attribute) and sub.value.func.attr in {"lstat", "stat"}):
            stat_result_vars.add(sub.targets[0].id)

    if cls_node is not None and fn_name.endswith(".__post_init__") and _sc_is_frozen_dataclass(cls_node):
        declared = _sc_dataclass_fields(cls_node)

        def walk_post_init(node: ast.AST, field_vars: frozenset[str], item_field_vars: frozenset[str]) -> None:
            if isinstance(node, ast.For) and isinstance(node.iter, (ast.Tuple, ast.List)) and node.iter.elts:
                if isinstance(node.target, ast.Name):
                    if all(isinstance(e, ast.Constant) and type(e.value) is str and e.value in declared for e in node.iter.elts):
                        nxt = field_vars | {node.target.id}
                        for stmt in node.body:
                            walk_post_init(stmt, nxt, item_field_vars)
                        for stmt in node.orelse:
                            walk_post_init(stmt, field_vars, item_field_vars)
                        return
                elif (isinstance(node.target, ast.Tuple) and len(node.target.elts) == 3
                        and all(isinstance(x, ast.Name) for x in node.target.elts)):
                    fn_v, ty_v, id_v = [x.id for x in node.target.elts if isinstance(x, ast.Name)]
                    ok_rows = True
                    for elem in node.iter.elts:
                        if not (isinstance(elem, (ast.Tuple, ast.List)) and len(elem.elts) == 3):
                            ok_rows = False
                            break
                        f_e, t_e, i_e = elem.elts
                        if not (isinstance(f_e, ast.Constant) and type(f_e.value) is str and f_e.value in declared):
                            ok_rows = False
                            break
                        target_cls = top_map.get(t_e.id) if isinstance(t_e, ast.Name) else None
                        if not (isinstance(target_cls, ast.ClassDef) and _sc_is_frozen_dataclass(target_cls)):
                            ok_rows = False
                            break
                        if not (isinstance(i_e, ast.Constant) and type(i_e.value) is str
                                and i_e.value in _sc_dataclass_fields(target_cls)):
                            ok_rows = False
                            break
                    if ok_rows:
                        has_guard = any(
                            isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                            and call.func.id == "isinstance" and len(call.args) == 2
                            and isinstance(call.args[1], ast.Name) and call.args[1].id == ty_v
                            for stmt in node.body for call in ast.walk(stmt)
                        )
                        if has_guard:
                            for stmt in node.body:
                                walk_post_init(stmt, field_vars | {fn_v}, item_field_vars | {id_v})
                            for stmt in node.orelse:
                                walk_post_init(stmt, field_vars, item_field_vars)
                            return
            if isinstance(node, ast.Call) and not node.keywords:
                if (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "object" and node.func.attr == "__setattr__"
                        and len(node.args) == 3 and isinstance(node.args[0], ast.Name) and node.args[0].id == "self"):
                    arg1 = node.args[1]
                    if ((isinstance(arg1, ast.Constant) and type(arg1.value) is str and arg1.value in declared)
                            or (isinstance(arg1, ast.Name) and arg1.id in field_vars)):
                        safe_set.add(id(node.func))
                if isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) == 2:
                    arg0, arg1 = node.args
                    if isinstance(arg0, ast.Name) and arg0.id == "self":
                        if ((isinstance(arg1, ast.Constant) and type(arg1.value) is str and arg1.value in declared)
                                or (isinstance(arg1, ast.Name) and arg1.id in field_vars)):
                            safe_get.add(id(node))
                    elif isinstance(arg1, ast.Name) and arg1.id in item_field_vars:
                        safe_get.add(id(node))
            for child in ast.iter_child_nodes(node):
                walk_post_init(child, field_vars, item_field_vars)

        walk_post_init(root_node, frozenset(), frozenset())

    if (cls_node is not None and fn_name.endswith(".__init__")
            and isinstance(root_node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and _sc_is_clean_frozen_dc_node(cls_node) and _unshadowed("object")):
        declared = _sc_dataclass_fields(cls_node)
        pos = [*root_node.args.posonlyargs, *root_node.args.args]
        nested_self = any(
            sub is not root_node
            and isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            and any(
                a.arg == "self"
                for a in (*sub.args.posonlyargs, *sub.args.args, *sub.args.kwonlyargs,
                          *(() if sub.args.vararg is None else (sub.args.vararg,)),
                          *(() if sub.args.kwarg is None else (sub.args.kwarg,)))
            )
            for sub in ast.walk(root_node)
        )
        if pos and pos[0].arg == "self" and store_counts.get("self", 0) == 0 and not nested_self:
            for sub in ast.walk(root_node):
                if (isinstance(sub, ast.Call) and not sub.keywords
                        and not any(isinstance(a, ast.Starred) for a in sub.args)
                        and isinstance(sub.func, ast.Attribute)
                        and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "object"
                        and sub.func.attr == "__setattr__"
                        and len(sub.args) == 3
                        and isinstance(sub.args[0], ast.Name)
                        and sub.args[0].id == "self"
                        and isinstance(sub.args[1], ast.Constant)
                        and type(sub.args[1].value) is str
                        and sub.args[1].value in declared):
                    safe_set.add(id(sub.func))

    def _exact_frozen_dc_guard(test: ast.AST) -> tuple[str, str] | None:
        if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Is)
                and len(test.comparators) == 1 and isinstance(test.comparators[0], ast.Name)
                and isinstance(test.left, ast.Call) and not test.left.keywords
                and isinstance(test.left.func, ast.Name) and test.left.func.id == "type"
                and len(test.left.args) == 1 and isinstance(test.left.args[0], ast.Name)):
            var_name = test.left.args[0].id
            cls_name = test.comparators[0].id
            target_cls = top_map.get(cls_name)
            if (isinstance(target_cls, ast.ClassDef) and _sc_is_frozen_dataclass(target_cls)
                    and store_counts.get(var_name, 0) == 0):
                return var_name, cls_name
        return None

    self_dc_fields = _sc_dataclass_fields(cls_node) if (cls_node is not None and _sc_is_frozen_dataclass(cls_node)) else frozenset()

    def _is_ast_node_annotation(ann: ast.AST | None) -> bool:
        if ann is None:
            return False
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            left_none = isinstance(ann.left, ast.Constant) and ann.left.value is None
            right_none = isinstance(ann.right, ast.Constant) and ann.right.value is None
            if left_none:
                return _is_ast_node_annotation(ann.right)
            if right_none:
                return _is_ast_node_annotation(ann.left)
            return False
        dotted = _sc_dotted(ann)
        if dotted is None:
            return False
        head, _, rest = dotted.partition(".")
        full = (aliases[head] + ("." + rest if rest else "")) if head in aliases else dotted
        return full == "ast.AST"

    ast_node_params: set[str] = set()
    if isinstance(root_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for arg in (*root_node.args.posonlyargs, *root_node.args.args, *root_node.args.kwonlyargs):
            if store_counts.get(arg.arg, 0) == 0 and _is_ast_node_annotation(arg.annotation):
                ast_node_params.add(arg.arg)

    def _is_dc_fields_call(call_node: ast.Call) -> bool:
        if call_node.keywords or len(call_node.args) != 1 or not isinstance(call_node.args[0], ast.Name):
            return False
        dotted = _sc_dotted(call_node.func)
        if dotted == "fields":
            return aliases.get("fields") == "dataclasses.fields"
        if dotted is not None and "." in dotted:
            head, _, tail = dotted.partition(".")
            return tail == "fields" and aliases.get(head) == "dataclasses"
        return False

    frozen_dc_tuples: set[str] = set()
    if is_bundled_frozen_dc is not None and "type" not in aliases and "getattr" not in aliases and store_counts.get("getattr", 0) == 0:
        for sub in ast.walk(root_node):
            if (isinstance(sub, ast.Assign) and len(sub.targets) == 1
                    and isinstance(sub.targets[0], ast.Name)
                    and store_counts.get(sub.targets[0].id, 0) == 1
                    and sub.targets[0].id not in all_param_names
                    and isinstance(sub.value, ast.Tuple) and sub.value.elts
                    and all(isinstance(elt, ast.Name) and is_bundled_frozen_dc(elt.id) for elt in sub.value.elts)):
                frozen_dc_tuples.add(sub.targets[0].id)

    bundled_mod_vars: dict[str, str] = {}
    mod_call_vars: dict[str, tuple[str, str]] = {}
    if resolve_bundled_module_getter is not None and "getattr" not in aliases and store_counts.get("getattr", 0) == 0:
        for sub in ast.walk(root_node):
            if (isinstance(sub, ast.Assign) and len(sub.targets) == 1
                    and isinstance(sub.targets[0], ast.Name)
                    and store_counts.get(sub.targets[0].id, 0) == 1
                    and sub.targets[0].id not in all_param_names
                    and isinstance(sub.value, ast.Call) and not sub.value.args and not sub.value.keywords
                    and isinstance(sub.value.func, ast.Name)):
                target_rel = resolve_bundled_module_getter(sub.value.func.id)
                if target_rel is not None:
                    bundled_mod_vars[sub.targets[0].id] = target_rel
        if bundled_mod_vars:
            for sub in ast.walk(root_node):
                if (isinstance(sub, ast.Assign) and len(sub.targets) == 1
                        and isinstance(sub.targets[0], ast.Name)
                        and store_counts.get(sub.targets[0].id, 0) == 1
                        and sub.targets[0].id not in all_param_names
                        and isinstance(sub.value, ast.Call)
                        and isinstance(sub.value.func, ast.Attribute)
                        and isinstance(sub.value.func.value, ast.Name)
                        and sub.value.func.value.id in bundled_mod_vars):
                    mod_call_vars[sub.targets[0].id] = (
                        bundled_mod_vars[sub.value.func.value.id],
                        sub.value.func.attr,
                    )

    def _collect_fn_exact_type_bindings(fn_node: ast.AST) -> dict[str, str]:
        if not frozen_dc_tuples or not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return {}
        fn_params = {
            a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs)
        }
        bindings: dict[str, str] = {}
        for stmt in fn_node.body:
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and store_counts.get(stmt.targets[0].id, 0) == 1
                    and stmt.targets[0].id not in all_param_names
                    and isinstance(stmt.value, ast.Call) and not stmt.value.keywords
                    and isinstance(stmt.value.func, ast.Name) and stmt.value.func.id == "type"
                    and len(stmt.value.args) == 1 and isinstance(stmt.value.args[0], ast.Name)
                    and stmt.value.args[0].id in fn_params
                    and store_counts.get(stmt.value.args[0].id, 0) == 0):
                bindings[stmt.targets[0].id] = stmt.value.args[0].id
        return bindings

    def _literal_self_field_var(target: ast.AST, iter_node: ast.AST) -> str | None:
        if not self_dc_fields or not isinstance(iter_node, (ast.Tuple, ast.List)) or not iter_node.elts:
            return None
        if isinstance(target, ast.Name):
            if all(isinstance(elt, ast.Constant) and type(elt.value) is str and elt.value in self_dc_fields for elt in iter_node.elts):
                return target.id
            return None
        if isinstance(target, (ast.Tuple, ast.List)) and target.elts:
            for slot_idx, t_elt in enumerate(target.elts):
                if isinstance(t_elt, ast.Name) and all(
                    isinstance(elt, (ast.Tuple, ast.List))
                    and len(elt.elts) == len(target.elts)
                    and isinstance(elt.elts[slot_idx], ast.Constant)
                    and type(elt.elts[slot_idx].value) is str
                    and elt.elts[slot_idx].value in self_dc_fields
                    for elt in iter_node.elts
                ):
                    return t_elt.id
        return None

    def _match_type_is_not(expr: ast.AST) -> tuple[str, str] | None:
        if (isinstance(expr, ast.Compare) and len(expr.ops) == 1
                and isinstance(expr.ops[0], ast.IsNot) and len(expr.comparators) == 1
                and isinstance(expr.comparators[0], ast.Name)
                and isinstance(expr.left, ast.Call) and not expr.left.keywords
                and isinstance(expr.left.func, ast.Name) and expr.left.func.id == "type"
                and len(expr.left.args) == 1 and not isinstance(expr.left.args[0], ast.Starred)):
            dotted = _sc_dotted(expr.left.args[0])
            if dotted is not None:
                return dotted, expr.comparators[0].id
        return None

    def _is_stable_plain_target(dotted: str, early_dc: dict[str, str], cur_fn_params: frozenset[str]) -> bool:
        if "." not in dotted:
            return (
                dotted not in aliases
                and dotted not in module_containers
                and store_counts.get(dotted, 0) == 0
                and (dotted in cur_fn_params or (tree is not None and not _sc_name_rebound_at_module_level(tree, dotted)))
            )
        if dotted.count(".") == 1 and bundled_frozen_dc_fields is not None:
            base, attr = dotted.split(".")
            dc_cls = early_dc.get(base)
            if dc_cls is None or base in aliases or base in module_containers or store_counts.get(base, 0) != 0:
                return False
            dc_fields = bundled_frozen_dc_fields(dc_cls)
            return dc_fields is not None and attr in dc_fields
        return False

    def _early_exit_not_frozen_dc_guard(stmt: ast.AST, cur_fn_params: frozenset[str]) -> tuple[str, str] | None:
        if (bundled_frozen_dc_fields is None
                or not isinstance(stmt, ast.If) or stmt.orelse
                or len(stmt.body) != 1
                or not isinstance(stmt.body[0], (ast.Raise, ast.Return))
                or not _unshadowed("type")):
            return None
        cond = (
            stmt.test.values[0]
            if isinstance(stmt.test, ast.BoolOp) and isinstance(stmt.test.op, ast.Or) and stmt.test.values
            else stmt.test
        )
        matched = _match_type_is_not(cond)
        if matched is None:
            return None
        var_name, cls_name = matched
        if ("." in var_name
                or var_name in aliases or var_name in module_containers
                or store_counts.get(var_name, 0) != 0
                or not (var_name in cur_fn_params or (tree is not None and not _sc_name_rebound_at_module_level(tree, var_name)))
                or store_counts.get(cls_name, 0) != 0 or cls_name in all_param_names):
            return None
        if bundled_frozen_dc_fields(cls_name) is None:
            return None
        return var_name, cls_name

    def _own_params(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> frozenset[str]:
        spec = fn_node.args
        names = {a.arg for a in (*spec.posonlyargs, *spec.args, *spec.kwonlyargs)}
        if spec.vararg is not None:
            names.add(spec.vararg.arg)
        if spec.kwarg is not None:
            names.add(spec.kwarg.arg)
        return frozenset(names)

    def walk_seq(
        stmts: list[ast.stmt],
        field_loops: dict[str, str],
        exact_dc_vars: dict[str, str],
        dc_fields_vars: dict[str, str],
        self_field_vars: frozenset[str],
        cur_type_bindings: dict[str, str],
        cur_tuple_types: dict[str, str],
        early_dc: dict[str, str],
        cur_fn_params: frozenset[str],
    ) -> None:
        cur_early = dict(early_dc)
        for stmt in stmts:
            walk_general(
                stmt, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            guard = _early_exit_not_frozen_dc_guard(stmt, cur_fn_params)
            if guard is not None:
                cur_early[guard[0]] = guard[1]

    def walk_general(
        node: ast.AST,
        field_loops: dict[str, str],
        exact_dc_vars: dict[str, str],
        dc_fields_vars: dict[str, str],
        self_field_vars: frozenset[str] = frozenset(),
        fn_type_bindings: dict[str, str] | None = None,
        exact_tuple_type_vars: dict[str, str] | None = None,
        early_dc: dict[str, str] | None = None,
        cur_fn_params: frozenset[str] = frozenset(),
    ) -> None:
        cur_type_bindings = fn_type_bindings or {}
        cur_tuple_types = exact_tuple_type_vars or {}
        cur_early = early_dc or {}
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_tb = _collect_fn_exact_type_bindings(node)
            own = _own_params(node)
            for child in (*node.decorator_list, *node.args.defaults,
                          *(d for d in node.args.kw_defaults if d is not None)):
                walk_general(
                    child, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                    local_tb, {}, cur_early, cur_fn_params,
                )
            walk_seq(
                node.body, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                local_tb, {}, {}, own,
            )
            return
        if isinstance(node, ast.IfExp):
            guard = _exact_frozen_dc_guard(node.test)
            walk_general(
                node.test, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            body_dc = {**exact_dc_vars, guard[0]: guard[1]} if guard is not None else exact_dc_vars
            walk_general(
                node.body, field_loops, body_dc, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            walk_general(
                node.orelse, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            return
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            if _unshadowed("type") and _unshadowed("vars") and is_clean_plain_bundled_cls is not None:
                guarded_plain: dict[str, str] = {}
                for item in node.values:
                    matched = _match_type_is_not(item)
                    if (matched is not None
                            and store_counts.get(matched[1], 0) == 0
                            and matched[1] not in all_param_names
                            and _is_stable_plain_target(matched[0], cur_early, cur_fn_params)
                            and is_clean_plain_bundled_cls(matched[1])):
                        guarded_plain[matched[0]] = matched[1]
                    elif (isinstance(item, ast.Call) and not item.keywords
                            and isinstance(item.func, ast.Name) and item.func.id == "vars"
                            and len(item.args) == 1 and not isinstance(item.args[0], ast.Starred)):
                        arg_dotted = _sc_dotted(item.args[0])
                        if arg_dotted is not None and arg_dotted in guarded_plain:
                            safe_get.add(id(item))
        if isinstance(node, ast.If):
            if isinstance(node.test, ast.BoolOp) and isinstance(node.test.op, ast.And):
                enum_vars: set[str] = set()
                type_vars: set[str] = set()
                for item in node.test.values:
                    if (isinstance(item, ast.Call) and isinstance(item.func, ast.Name)
                            and len(item.args) == 2 and isinstance(item.args[0], ast.Name)):
                        if item.func.id == "isinstance" and isinstance(item.args[1], ast.Name) and item.args[1].id == "type":
                            type_vars.add(item.args[0].id)
                        if item.func.id == "issubclass" and isinstance(item.args[1], ast.Name) and item.args[1].id == "Enum":
                            enum_vars.add(item.args[0].id)
                guarded = type_vars & enum_vars
                if guarded:
                    for sub in node.body:
                        for call in ast.walk(sub):
                            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                                    and call.func.id in guarded and len(call.args) == 1 and not call.keywords):
                                safe_enum.add(id(call))
            guard = _exact_frozen_dc_guard(node.test)
            walk_general(
                node.test, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            if guard is not None:
                body_dc = {**exact_dc_vars, guard[0]: guard[1]}
                walk_seq(
                    node.body, field_loops, body_dc, dc_fields_vars, self_field_vars,
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
                walk_seq(
                    node.orelse, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
                return
            if (cur_type_bindings and isinstance(node.test, ast.Compare)
                    and len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.In)
                    and len(node.test.comparators) == 1
                    and isinstance(node.test.left, ast.Name)
                    and node.test.left.id in cur_type_bindings
                    and isinstance(node.test.comparators[0], ast.Name)
                    and node.test.comparators[0].id in frozen_dc_tuples):
                body_tuple_types = {**cur_tuple_types, node.test.left.id: cur_type_bindings[node.test.left.id]}
                walk_seq(
                    node.body, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                    cur_type_bindings, body_tuple_types, cur_early, cur_fn_params,
                )
                walk_seq(
                    node.orelse, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
                return
            walk_seq(
                node.body, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            walk_seq(
                node.orelse, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            extra = dict(field_loops)
            extra_dc_fields = dict(dc_fields_vars)
            extra_self_fields = set(self_field_vars)
            for gen in node.generators:
                if (isinstance(gen.target, ast.Name) and isinstance(gen.iter, ast.Call)
                        and _sc_dotted(gen.iter.func) in {"fields", "dataclasses.fields"}
                        and len(gen.iter.args) == 1 and isinstance(gen.iter.args[0], ast.Name)):
                    extra[gen.target.id] = gen.iter.args[0].id
                elif (isinstance(gen.target, ast.Name) and isinstance(gen.iter, ast.Attribute)
                        and gen.iter.attr == "__dataclass_fields__"
                        and isinstance(gen.iter.value, ast.Name)):
                    target_cls = top_map.get(gen.iter.value.id)
                    if isinstance(target_cls, ast.ClassDef) and _sc_is_frozen_dataclass(target_cls):
                        extra_dc_fields[gen.target.id] = gen.iter.value.id
                else:
                    lit_var = _literal_self_field_var(gen.target, gen.iter)
                    if lit_var is not None:
                        extra_self_fields.add(lit_var)
            for child in ast.iter_child_nodes(node):
                walk_general(
                    child, extra, exact_dc_vars, extra_dc_fields, frozenset(extra_self_fields),
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
            return
        if isinstance(node, ast.For):
            walk_general(
                node.target, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            walk_general(
                node.iter, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            if (isinstance(node.target, ast.Name) and isinstance(node.iter, ast.Call)
                    and _sc_dotted(node.iter.func) in {"fields", "dataclasses.fields"}
                    and len(node.iter.args) == 1 and isinstance(node.iter.args[0], ast.Name)):
                extra = {**field_loops, node.target.id: node.iter.args[0].id}
                walk_seq(
                    node.body, extra, exact_dc_vars, dc_fields_vars, self_field_vars,
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
                walk_seq(
                    node.orelse, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
                return
            lit_var = _literal_self_field_var(node.target, node.iter)
            if lit_var is not None:
                next_self_fields = self_field_vars | {lit_var}
                walk_seq(
                    node.body, field_loops, exact_dc_vars, dc_fields_vars, next_self_fields,
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
                walk_seq(
                    node.orelse, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
                return
            walk_seq(
                node.body, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            walk_seq(
                node.orelse, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            return
        if isinstance(node, ast.While):
            walk_general(
                node.test, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            walk_seq(
                node.body, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            walk_seq(
                node.orelse, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            return
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for witem in node.items:
                walk_general(
                    witem, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
            walk_seq(
                node.body, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            return
        if isinstance(node, ast.Try):
            walk_seq(
                node.body, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            for handler in node.handlers:
                walk_seq(
                    handler.body, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                    cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
                )
            walk_seq(
                node.orelse, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            walk_seq(
                node.finalbody, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )
            return
        if isinstance(node, ast.Call) and not node.keywords and isinstance(node.func, ast.Name) and node.func.id == "getattr":
            if (len(node.args) == 2 and isinstance(node.args[0], ast.Name)
                    and isinstance(node.args[1], ast.Attribute) and node.args[1].attr == "name"
                    and isinstance(node.args[1].value, ast.Name)
                    and field_loops.get(node.args[1].value.id) == node.args[0].id):
                safe_get.add(id(node))
            elif (len(node.args) == 2 and isinstance(node.args[0], ast.Name)
                    and isinstance(node.args[1], ast.Attribute) and node.args[1].attr == "name"
                    and isinstance(node.args[1].value, ast.Name)
                    and cur_tuple_types.get(field_loops.get(node.args[1].value.id, "")) == node.args[0].id
                    and (aliases.get("fields") == "dataclasses.fields"
                         or any(v == "dataclasses" for v in aliases.values()))):
                safe_get.add(id(node))
            elif (len(node.args) == 2 and isinstance(node.args[0], ast.Name)
                    and node.args[0].id == "self"
                    and isinstance(node.args[1], ast.Name)
                    and node.args[1].id in self_field_vars):
                safe_get.add(id(node))
            elif (len(node.args) == 2 and isinstance(node.args[0], ast.Name)
                    and isinstance(node.args[1], ast.Name)
                    and exact_dc_vars.get(node.args[0].id) is not None
                    and dc_fields_vars.get(node.args[1].id) == exact_dc_vars.get(node.args[0].id)):
                safe_get.add(id(node))
            elif (len(node.args) == 3 and isinstance(node.args[0], ast.Name)
                    and isinstance(node.args[1], ast.Constant) and type(node.args[1].value) is str
                    and isinstance(node.args[2], ast.Constant) and type(node.args[2].value) is int):
                mod_name = aliases.get(node.args[0].id)
                if (node.args[2].value == 0
                        and mod_name in _SYMBOL_CLOSURE_OS_STAT_CONSTANTS
                        and node.args[1].value in _SYMBOL_CLOSURE_OS_STAT_CONSTANTS[mod_name]):
                    safe_get.add(id(node))
                elif (node.args[2].value == _SYMBOL_CLOSURE_STAT_REPARSE_DEFAULT
                        and mod_name == "stat"
                        and node.args[1].value == "FILE_ATTRIBUTE_REPARSE_POINT"):
                    safe_get.add(id(node))
                elif (node.args[2].value == 0
                        and node.args[0].id in stat_result_vars
                        and node.args[1].value == "st_file_attributes"):
                    safe_get.add(id(node))
                elif (node.args[2].value == 1
                        and node.args[0].id in ast_node_params
                        and node.args[1].value == "lineno"):
                    safe_get.add(id(node))
            elif (len(node.args) == 3 and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in ast_node_params
                    and isinstance(node.args[1], ast.Constant) and node.args[1].value == "end_lineno"
                    and isinstance(node.args[2], ast.Constant) and node.args[2].value is None):
                safe_get.add(id(node))
            elif (len(node.args) == 3 and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in bundled_mod_vars
                    and isinstance(node.args[1], ast.Constant) and type(node.args[1].value) is str
                    and node.args[1].value.isidentifier()
                    and not (node.args[1].value.startswith("__") and node.args[1].value.endswith("__"))
                    and isinstance(node.args[2], ast.Constant) and node.args[2].value is None
                    and is_safe_bundled_module_attr is not None
                    and is_safe_bundled_module_attr(bundled_mod_vars[node.args[0].id], node.args[1].value)):
                safe_get.add(id(node))
            elif (len(node.args) == 3
                    and isinstance(node.args[0], ast.Attribute)
                    and isinstance(node.args[0].value, ast.Name)
                    and node.args[0].value.id in mod_call_vars
                    and isinstance(node.args[1], ast.Constant) and node.args[1].value == "value"
                    and isinstance(node.args[2], ast.Attribute)
                    and isinstance(node.args[2].value, ast.Name)
                    and node.args[2].value.id == node.args[0].value.id
                    and node.args[2].attr == node.args[0].attr
                    and is_proven_enum_field_return is not None
                    and is_proven_enum_field_return(
                        mod_call_vars[node.args[0].value.id][0],
                        mod_call_vars[node.args[0].value.id][1],
                        node.args[0].attr,
                    )):
                safe_get.add(id(node))
        if (isinstance(node, ast.Compare) and len(node.ops) == 1
                and isinstance(node.ops[0], (ast.In, ast.NotIn))
                and len(node.comparators) == 1
                and isinstance(node.left, ast.Constant) and type(node.left.value) is str
                and node.left.value.isidentifier()
                and not (node.left.value.startswith("__") and node.left.value.endswith("__"))):
            comp = node.comparators[0]
            if (isinstance(comp, ast.Call) and not comp.args and not comp.keywords
                    and isinstance(comp.func, ast.Name) and comp.func.id == "locals"
                    and "locals" not in aliases):
                safe_get.add(id(comp))
        for child in ast.iter_child_nodes(node):
            walk_general(
                child, field_loops, exact_dc_vars, dc_fields_vars, self_field_vars,
                cur_type_bindings, cur_tuple_types, cur_early, cur_fn_params,
            )

    walk_general(root_node, {}, {}, {})
    return safe_set, safe_get, safe_enum


def _sc_build_symbol_closure(
    root: Path,
    sorted_paths: tuple[str, ...],
    files_map: dict[str, str],
    package_dirs: frozenset[str],
    records_review: Any,
    *,
    fail_fast: bool = False,
) -> dict[str, Any]:
    """Compute a fail-closed, symbol-granular reachable AST closure for pure-Python sources."""
    lazy_exports = records_review._lazy_export_names(root)
    owned_paths_set = frozenset(sorted_paths)
    loaded: dict[str, dict[str, Any]] = {}
    methods_by_name: dict[str, list[tuple[str, ast.ClassDef, ast.AST]]] = {}
    open_sites: set[tuple[str, int, str, str]] = set()
    write_sites: set[tuple[str, int, str, str]] = set()
    vocab: set[str] = set()
    absent: set[str] = set()
    visited: set[tuple[str, int]] = set()
    queue: list[tuple[str, ast.AST | None, ast.ClassDef | None, str]] = []

    evidence_rel = "src/verifier/core/evidence.py"
    evidence_session_fqn = "verifier.core.evidence.VerificationSession"
    evidence_mech_fqn = "verifier.core.evidence.VerificationMechanism"
    evidence_closed_methods = frozenset({"__init__", "register", "evaluate", "_snapshot_binding", "_unknown"})
    evidence_session_referenced = False
    evidence_session_open = evidence_rel in sorted_paths
    evidence_session_enqueued_mode: str | None = None

    rs_rel = "src/verifier/domains/contracts/retained_selection.py"
    rs_fqn_prefix = "verifier.domains.contracts.retained_selection."
    rs_pos_error_idx: dict[str, int | None] = {
        "record": 3,
        "commitment": 1,
        "limits": 2,
        "policy": None,
    }
    rs_referenced = False
    rs_open = rs_rel in sorted_paths
    deferred_rs_open: set[tuple[str, int, str, str]] = set()
    param_method_calls: set[str] = set()

    root_by_pkg = {top_pkg: prefix for prefix, top_pkg in _SYMBOL_CLOSURE_PKG_ROOTS}

    def _is_local_pkg(dotted: str) -> bool:
        return dotted.split(".", 1)[0] in root_by_pkg

    def mod_rel(dotted: str) -> str | None:
        top_pkg = dotted.split(".", 1)[0]
        prefix = root_by_pkg.get(top_pkg)
        if prefix is None:
            return None
        base = prefix + "/".join(dotted.split("."))
        for candidate in (base + ".py", base + "/__init__.py"):
            if candidate in files_map:
                return candidate
            absent.add(candidate)
        return None

    def init_rels(dotted: str) -> list[str]:
        parts = dotted.split(".")
        prefix = root_by_pkg.get(parts[0])
        if prefix is None:
            return []
        found: list[str] = []
        for idx in range(1, len(parts)):
            cand = prefix + "/".join(parts[:idx]) + "/__init__.py"
            if cand in files_map:
                found.append(cand)
            else:
                absent.add(cand)
        return found

    def load_mod(rel: str) -> None:
        if rel in loaded:
            return
        expected_digest = files_map.get(rel)
        if expected_digest is None:
            open_sites.add((rel, 0, "unreadable", rel))
            return
        info = _sc_load_module(root, rel, expected_digest, records_review._PRIVATE_CALLABLE_NAMES)
        if info is None:
            open_sites.add((rel, 0, "unreadable", rel))
            return
        loaded[rel] = info
        for mname, items in info["methods"].items():
            methods_by_name.setdefault(mname, []).extend(items)
        if (rel, 0) not in visited:
            visited.add((rel, 0))
            queue.append((rel, None, None, "<module>"))
        dotted = _sc_dotted_of_rel(rel)
        if dotted:
            for init_rel in init_rels(dotted):
                load_mod(init_rel)

    def resolve_and_load(rel: str, dotted: str, line: int) -> tuple[str, list[str]] | None:
        top_pkg = dotted.split(".")[0]
        pkg_prefix = root_by_pkg.get(top_pkg)
        if pkg_prefix is None:
            if top_pkg not in records_review._STDLIB_MODULES:
                open_sites.add((rel, line, "external_dependency", dotted))
            return None
        parts = dotted.split(".")
        for k in range(len(parts), 0, -1):
            prefix = ".".join(parts[:k])
            mr = mod_rel(prefix)
            if mr is not None:
                load_mod(mr)
                return mr, parts[k:]
        if (pkg_prefix + "/".join(parts)) in package_dirs:
            return None
        open_sites.add((rel, line, "unresolved_project_import", dotted))
        return None

    def _resolve_local_def(caller_rel: str, expr: ast.AST) -> tuple[str, str, ast.AST] | None:
        caller_info = loaded.get(caller_rel)
        if caller_info is None:
            return None
        dotted = _sc_dotted(expr)
        if dotted is None:
            return None
        if "." not in dotted and dotted in caller_info["toplevel"]:
            return caller_rel, dotted, caller_info["toplevel"][dotted]
        head, _, rest = dotted.partition(".")
        if head in caller_info["aliases"]:
            full = caller_info["aliases"][head] + ("." + rest if rest else "")
            if _is_local_pkg(full):
                res = resolve_and_load(caller_rel, full, getattr(expr, "lineno", 0))
                if res is not None and len(res[1]) == 1:
                    t_info = loaded.get(res[0])
                    if t_info is not None and res[1][0] in t_info["toplevel"]:
                        return res[0], res[1][0], t_info["toplevel"][res[1][0]]
        return None

    def _is_clean_bundled_frozen_dc(caller_rel: str, cls_name: str, seen: frozenset[tuple[str, str]] = frozenset()) -> bool:
        resolved = _resolve_local_def(caller_rel, ast.Name(id=cls_name, ctx=ast.Load()))
        if resolved is None:
            return False
        t_rel, t_name, t_node = resolved
        if (t_rel, t_name) in seen or not isinstance(t_node, ast.ClassDef):
            return False
        if not _sc_is_clean_frozen_dc_node(t_node):
            return False
        nxt_seen = seen | {(t_rel, t_name)}
        for base in t_node.bases:
            if isinstance(base, ast.Name) and base.id == "object":
                t_info = loaded.get(t_rel)
                if t_info is None or "object" in t_info["aliases"] or "object" in t_info["toplevel"]:
                    return False
                continue
            if not isinstance(base, ast.Name) or not _is_clean_bundled_frozen_dc(t_rel, base.id, nxt_seen):
                return False
        return True

    def _resolve_clean_bundled_frozen_dc_fields(caller_rel: str, cls_name: str) -> frozenset[str] | None:
        if not _is_clean_bundled_frozen_dc(caller_rel, cls_name):
            return None
        resolved = _resolve_local_def(caller_rel, ast.Name(id=cls_name, ctx=ast.Load()))
        if resolved is None or not isinstance(resolved[2], ast.ClassDef):
            return None
        t_rel, t_name, t_node = resolved
        enqueue_symbol(t_rel, t_name)
        return _sc_dataclass_fields(t_node)

    def _is_clean_plain_bundled_cls(caller_rel: str, cls_name: str, seen: frozenset[tuple[str, str]] = frozenset()) -> bool:
        resolved = _resolve_local_def(caller_rel, ast.Name(id=cls_name, ctx=ast.Load()))
        if resolved is None:
            return False
        t_rel, t_name, t_node = resolved
        if (t_rel, t_name) in seen or not isinstance(t_node, ast.ClassDef):
            return False
        if t_node.keywords or t_node.decorator_list or _sc_has_custom_attr_hooks(t_node):
            return False
        t_info = loaded.get(t_rel)
        if t_info is None:
            return False
        nxt_seen = seen | {(t_rel, t_name)}
        for base in t_node.bases:
            if isinstance(base, ast.Name) and base.id == "object":
                if ("object" in t_info["aliases"] or "object" in t_info["toplevel"]
                        or _sc_name_rebound_at_module_level(t_info["tree"], "object")):
                    return False
                continue
            if not isinstance(base, ast.Name) or not _is_clean_plain_bundled_cls(t_rel, base.id, nxt_seen):
                return False
        enqueue_symbol(t_rel, t_name)
        return True

    def _resolve_bundled_module_getter(caller_rel: str, getter_name: str) -> str | None:
        caller_info = loaded.get(caller_rel)
        if caller_info is None:
            return None
        fn_node = caller_info["toplevel"].get(getter_name)
        if (not isinstance(fn_node, ast.FunctionDef) or fn_node.decorator_list
                or fn_node.args.posonlyargs or fn_node.args.args or fn_node.args.kwonlyargs
                or fn_node.args.vararg is not None or fn_node.args.kwarg is not None):
            return None
        body = list(fn_node.body)
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and type(body[0].value.value) is str:
            body = body[1:]
        if len(body) != 2:
            return None
        imp_stmt, ret_stmt = body
        if (not isinstance(imp_stmt, ast.ImportFrom) or imp_stmt.level < 1
                or len(imp_stmt.names) != 1 or imp_stmt.names[0].name == "*"
                or imp_stmt.names[0].asname is not None):
            return None
        imported_name = imp_stmt.names[0].name
        if not (isinstance(ret_stmt, ast.Return) and isinstance(ret_stmt.value, ast.Name)
                and ret_stmt.value.id == imported_name):
            return None
        base_mod = _sc_rel_target(caller_rel, imp_stmt.level, imp_stmt.module or "")
        if not base_mod:
            return None
        full_mod = base_mod + "." + imported_name
        res = resolve_and_load(caller_rel, full_mod, imp_stmt.lineno)
        if res is None or res[1]:
            return None
        target_rel = res[0]
        target_info = loaded.get(target_rel)
        if target_info is None or "__getattr__" in target_info["toplevel"] or "__dir__" in target_info["toplevel"]:
            return None
        enqueue_symbol(caller_rel, getter_name)
        return target_rel

    def _is_safe_bundled_module_attr(target_rel: str, attr_name: str) -> bool:
        target_info = loaded.get(target_rel)
        if target_info is None or "__getattr__" in target_info["toplevel"] or "__dir__" in target_info["toplevel"]:
            return False
        sym = target_info["toplevel"].get(attr_name)
        if not isinstance(sym, (ast.ClassDef, ast.FunctionDef)):
            return False
        enqueue_symbol(target_rel, attr_name)
        return True

    def _is_clean_bundled_enum_cls(target_rel: str, enum_name: str) -> bool:
        target_info = loaded.get(target_rel)
        if target_info is None:
            return False
        cls_node = target_info["toplevel"].get(enum_name)
        if not isinstance(cls_node, ast.ClassDef) or cls_node.keywords or cls_node.decorator_list or not cls_node.bases:
            return False
        t_aliases = target_info["aliases"]
        has_enum_base = False
        for base in cls_node.bases:
            bd = _sc_dotted(base)
            if bd is None:
                return False
            bh, _, br = bd.partition(".")
            full_base = (t_aliases[bh] + ("." + br if br else "")) if bh in t_aliases else bd
            if full_base == "enum.Enum":
                has_enum_base = True
            elif full_base in {"str", "int"} and bh not in t_aliases:
                continue
            else:
                return False
        if not has_enum_base:
            return False
        forbidden = {"__getattr__", "__getattribute__", "__setattr__", "__delattr__", "value"}
        for member in cls_node.body:
            if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name in forbidden:
                return False
            if isinstance(member, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id in forbidden for t in member.targets):
                    return False
            if isinstance(member, ast.AnnAssign) and isinstance(member.target, ast.Name) and member.target.id in forbidden:
                return False
        enqueue_symbol(target_rel, enum_name)
        return True

    def _is_proven_enum_field_return(target_rel: str, target_fn_name: str, field_name: str) -> bool:
        target_info = loaded.get(target_rel)
        if target_info is None:
            return False
        fn_node = target_info["toplevel"].get(target_fn_name)
        if not isinstance(fn_node, ast.FunctionDef) or not isinstance(fn_node.returns, ast.Name):
            return False
        ret_cls_name = fn_node.returns.id
        if not _is_clean_bundled_frozen_dc(target_rel, ret_cls_name):
            return False
        ret_cls_node = target_info["toplevel"].get(ret_cls_name)
        if not isinstance(ret_cls_node, ast.ClassDef):
            return False
        dc_fields = [
            (stmt.target.id, stmt.annotation)
            for stmt in ret_cls_node.body
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
        ]
        field_idx = next((idx for idx, (name, _ann) in enumerate(dc_fields) if name == field_name), None)
        if field_idx is None:
            return False
        field_ann = dc_fields[field_idx][1]
        if not isinstance(field_ann, ast.Name) or not _is_clean_bundled_enum_cls(target_rel, field_ann.id):
            return False
        enum_cls_name = field_ann.id

        def _shallow_stmts(fn: ast.FunctionDef) -> list[ast.AST]:
            out: list[ast.AST] = []
            stack: list[ast.AST] = list(fn.body)
            while stack:
                cur = stack.pop()
                out.append(cur)
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                stack.extend(ast.iter_child_nodes(cur))
            return out

        def _arg_is_enum_expr(arg_expr: ast.AST, single_assigns: dict[str, ast.AST]) -> bool:
            if isinstance(arg_expr, ast.Call) and isinstance(arg_expr.func, ast.Name) and arg_expr.func.id == enum_cls_name:
                return True
            if isinstance(arg_expr, ast.Name) and arg_expr.id in single_assigns:
                rhs = single_assigns[arg_expr.id]
                return isinstance(rhs, ast.Call) and isinstance(rhs.func, ast.Name) and rhs.func.id == enum_cls_name
            return False

        def _call_builds_dc_with_enum(call_expr: ast.AST, single_assigns: dict[str, ast.AST]) -> bool:
            if not (isinstance(call_expr, ast.Call) and isinstance(call_expr.func, ast.Name)
                    and call_expr.func.id == ret_cls_name):
                return False
            if any(isinstance(a, ast.Starred) for a in call_expr.args) or any(kw.arg is None for kw in call_expr.keywords):
                return False
            for kw in call_expr.keywords:
                if kw.arg == field_name:
                    return _arg_is_enum_expr(kw.value, single_assigns)
            if field_idx < len(call_expr.args):
                return _arg_is_enum_expr(call_expr.args[field_idx], single_assigns)
            return False

        def _fn_returns_proven_dc(cur_fn_name: str, depth: int) -> bool:
            if depth > 2:
                return False
            cur_fn = target_info["toplevel"].get(cur_fn_name)
            if not isinstance(cur_fn, ast.FunctionDef):
                return False
            enqueue_symbol(target_rel, cur_fn_name)
            fn_params = {
                a.arg for a in (*cur_fn.args.posonlyargs, *cur_fn.args.args, *cur_fn.args.kwonlyargs)
            }
            if cur_fn.args.vararg is not None:
                fn_params.add(cur_fn.args.vararg.arg)
            if cur_fn.args.kwarg is not None:
                fn_params.add(cur_fn.args.kwarg.arg)
            stmts = _shallow_stmts(cur_fn)
            stores: dict[str, int] = {}
            for sub in stmts:
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                    stores[sub.id] = stores.get(sub.id, 0) + 1
            single_assigns: dict[str, ast.AST] = {}
            for sub in stmts:
                if (isinstance(sub, ast.Assign) and len(sub.targets) == 1
                        and isinstance(sub.targets[0], ast.Name)
                        and stores.get(sub.targets[0].id, 0) == 1
                        and sub.targets[0].id not in fn_params):
                    single_assigns[sub.targets[0].id] = sub.value
            returns = [sub for sub in stmts if isinstance(sub, ast.Return)]
            if not returns:
                return False
            for ret in returns:
                val = ret.value
                if val is None:
                    return False
                if _call_builds_dc_with_enum(val, single_assigns):
                    continue
                if isinstance(val, ast.Name) and val.id in single_assigns:
                    rhs = single_assigns[val.id]
                    if _call_builds_dc_with_enum(rhs, single_assigns):
                        continue
                    if (isinstance(rhs, ast.Call) and isinstance(rhs.func, ast.Name)
                            and _fn_returns_proven_dc(rhs.func.id, depth + 1)):
                        continue
                return False
            return True

        if not _fn_returns_proven_dc(target_fn_name, 0):
            return False
        enqueue_symbol(target_rel, ret_cls_name)
        return True

    def _is_closed_bundled_class(t_rel: str, t_name: str, t_node: ast.AST, seen: frozenset[tuple[str, str]] = frozenset()) -> bool:
        if (t_rel, t_name) in seen or not isinstance(t_node, ast.ClassDef) or t_node.keywords:
            return False
        nxt_seen = seen | {(t_rel, t_name)}
        for base in t_node.bases:
            if isinstance(base, ast.Name) and base.id == "object":
                continue
            b_res = _resolve_local_def(t_rel, base)
            if b_res is None or not _is_closed_bundled_class(b_res[0], b_res[1], b_res[2], nxt_seen):
                return False
        return True

    def _is_closed_value_error_class(caller_rel: str, expr: ast.AST, seen: frozenset[tuple[str, str]] = frozenset()) -> bool:
        if isinstance(expr, ast.Name) and expr.id == "ValueError":
            caller_info = loaded.get(caller_rel)
            return caller_info is not None and "ValueError" not in caller_info["aliases"]
        resolved = _resolve_local_def(caller_rel, expr)
        if resolved is None:
            return False
        t_rel, t_name, t_node = resolved
        if (t_rel, t_name) in seen or not isinstance(t_node, ast.ClassDef) or t_node.keywords or not t_node.bases:
            return False
        nxt_seen = seen | {(t_rel, t_name)}
        if not all(_is_closed_value_error_class(t_rel, base, nxt_seen) for base in t_node.bases):
            return False
        enqueue_symbol(t_rel, t_name)
        return True

    def _expr_fqn(expr: ast.AST, cur_aliases: dict[str, str]) -> str | None:
        dotted = _sc_dotted(expr)
        if dotted is None:
            return None
        head, _, rest = dotted.partition(".")
        if head in cur_aliases:
            return cur_aliases[head] + ("." + rest if rest else "")
        return dotted

    def _audit_evidence_session_in_node(cur_rel: str, cur_node: ast.AST | None, cur_aliases: dict[str, str]) -> None:
        nonlocal evidence_session_referenced, evidence_session_open
        if cur_rel == evidence_rel:
            return
        if cur_node is None:
            cur_info = loaded[cur_rel]
            for stmt in cur_info["tree"].body:
                if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                for sub in ast.walk(stmt):
                    fqn = _expr_fqn(sub, cur_aliases) if isinstance(sub, (ast.Name, ast.Attribute)) else None
                    if fqn in {evidence_session_fqn, evidence_mech_fqn}:
                        evidence_session_referenced = True
                        evidence_session_open = True
            return
        if isinstance(cur_node, ast.ClassDef):
            for base in cur_node.bases:
                if _expr_fqn(base, cur_aliases) in {evidence_session_fqn, evidence_mech_fqn}:
                    evidence_session_referenced = True
                    evidence_session_open = True
            for stmt in cur_node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for sub in ast.walk(stmt):
                    fqn = _expr_fqn(sub, cur_aliases) if isinstance(sub, (ast.Name, ast.Attribute)) else None
                    if fqn in {evidence_session_fqn, evidence_mech_fqn}:
                        evidence_session_referenced = True
                        evidence_session_open = True
            return
        if not isinstance(cur_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        # Check parameter & return annotations directly (even with future annotations enabled!)
        for fn_sub in ast.walk(cur_node):
            if isinstance(fn_sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                ann_nodes: list[ast.AST] = []
                for a in (*fn_sub.args.posonlyargs, *fn_sub.args.args, *fn_sub.args.kwonlyargs):
                    if a.annotation is not None:
                        ann_nodes.append(a.annotation)
                if fn_sub.args.vararg and fn_sub.args.vararg.annotation is not None:
                    ann_nodes.append(fn_sub.args.vararg.annotation)
                if fn_sub.args.kwarg and fn_sub.args.kwarg.annotation is not None:
                    ann_nodes.append(fn_sub.args.kwarg.annotation)
                if fn_sub.returns is not None:
                    ann_nodes.append(fn_sub.returns)
                for ann in ann_nodes:
                    for sub in ast.walk(ann):
                        fqn = _expr_fqn(sub, cur_aliases) if isinstance(sub, (ast.Name, ast.Attribute)) else None
                        if fqn in {evidence_session_fqn, evidence_mech_fqn}:
                            evidence_session_referenced = True
                            evidence_session_open = True
        parent_map: dict[int, ast.AST] = {}
        store_cnts: dict[str, int] = {}
        fn_params: set[str] = set()
        stmt_prev: dict[int, ast.stmt] = {}
        for sub in ast.walk(cur_node):
            for ch in ast.iter_child_nodes(sub):
                parent_map[id(ch)] = sub
            for attr_name in ("body", "orelse", "finalbody"):
                seq = getattr(sub, attr_name, None)
                if isinstance(seq, list):
                    for idx in range(1, len(seq)):
                        stmt_prev[id(seq[idx])] = seq[idx - 1]
            if isinstance(sub, ast.Match):
                for case in sub.cases:
                    for idx in range(1, len(case.body)):
                        stmt_prev[id(case.body[idx])] = case.body[idx - 1]
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, (ast.Store, ast.Del)):
                store_cnts[sub.id] = store_cnts.get(sub.id, 0) + 1
            elif isinstance(sub, ast.ExceptHandler) and isinstance(sub.name, str):
                store_cnts[sub.name] = store_cnts.get(sub.name, 0) + 1
            elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and sub is not cur_node:
                store_cnts[sub.name] = store_cnts.get(sub.name, 0) + 1
            elif isinstance(sub, (ast.Import, ast.ImportFrom)):
                for imp_alias in sub.names:
                    bname = imp_alias.asname or imp_alias.name.split(".")[0]
                    store_cnts[bname] = store_cnts.get(bname, 0) + 1
            elif isinstance(sub, (ast.Global, ast.Nonlocal)):
                for gname in sub.names:
                    store_cnts[gname] = store_cnts.get(gname, 0) + 1
            elif isinstance(sub, (ast.MatchAs, ast.MatchStar)) and isinstance(sub.name, str):
                store_cnts[sub.name] = store_cnts.get(sub.name, 0) + 1
            elif isinstance(sub, ast.MatchMapping) and isinstance(sub.rest, str):
                store_cnts[sub.rest] = store_cnts.get(sub.rest, 0) + 1
            if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                arg_spec = sub.args
                fn_params.update(a.arg for a in (*arg_spec.posonlyargs, *arg_spec.args, *arg_spec.kwonlyargs))
                if arg_spec.vararg:
                    fn_params.add(arg_spec.vararg.arg)
                if arg_spec.kwarg:
                    fn_params.add(arg_spec.kwarg.arg)
        cur_info = loaded[cur_rel]

        def _es_unshadowed(name: str) -> bool:
            return (
                name not in cur_aliases
                and name not in cur_info["toplevel"]
                and name not in fn_params
                and store_cnts.get(name, 0) == 0
                and not _sc_name_rebound_at_module_level(cur_info["tree"], name)
            )

        fn_early_dc: dict[str, tuple[int, frozenset[str]]] = {}
        top_stmt_idx: dict[int, int] = {}
        for idx, top_stmt in enumerate(cur_node.body):
            for sub in ast.walk(top_stmt):
                top_stmt_idx[id(sub)] = idx
            if (isinstance(top_stmt, ast.If) and not top_stmt.orelse
                    and len(top_stmt.body) == 1
                    and isinstance(top_stmt.body[0], (ast.Raise, ast.Return))
                    and _es_unshadowed("type")):
                cond = (
                    top_stmt.test.values[0]
                    if isinstance(top_stmt.test, ast.BoolOp) and isinstance(top_stmt.test.op, ast.Or) and top_stmt.test.values
                    else top_stmt.test
                )
                if (isinstance(cond, ast.Compare) and len(cond.ops) == 1 and isinstance(cond.ops[0], ast.IsNot)
                        and len(cond.comparators) == 1 and isinstance(cond.comparators[0], ast.Name)
                        and isinstance(cond.left, ast.Call) and not cond.left.keywords
                        and isinstance(cond.left.func, ast.Name) and cond.left.func.id == "type"
                        and len(cond.left.args) == 1 and isinstance(cond.left.args[0], ast.Name)):
                    var_name = cond.left.args[0].id
                    dc_name = cond.comparators[0].id
                    if (var_name not in cur_aliases and store_cnts.get(var_name, 0) == 0
                            and var_name not in cur_info["module_containers"]
                            and store_cnts.get(dc_name, 0) == 0 and dc_name not in fn_params
                            and var_name not in fn_early_dc):
                        dc_fields = _resolve_clean_bundled_frozen_dc_fields(cur_rel, dc_name)
                        if dc_fields is not None:
                            fn_early_dc[var_name] = (idx, dc_fields)
        # Inspect every reference to VerificationSession / VerificationMechanism in the executable body
        local_session_vars: set[str] = set()
        exec_nodes = _sc_walk_body(cur_node, skip_annotations=bool(loaded[cur_rel].get("future_annotations", False)))
        for sub in exec_nodes:
            if isinstance(sub, ast.Attribute) and sub.attr == "evaluate_compound":
                evidence_session_open = True
            if not isinstance(sub, (ast.Name, ast.Attribute)):
                continue
            if isinstance(sub, ast.Name) and isinstance(parent_map.get(id(sub)), ast.Attribute) and parent_map[id(sub)].value is sub:
                continue
            fqn = _expr_fqn(sub, cur_aliases)
            if fqn == evidence_mech_fqn:
                evidence_session_referenced = True
                evidence_session_open = True
                continue
            if fqn != evidence_session_fqn:
                continue
            evidence_session_referenced = True
            call_node = parent_map.get(id(sub))
            assign_node = parent_map.get(id(call_node)) if call_node is not None else None
            if (isinstance(call_node, ast.Call) and call_node.func is sub
                    and isinstance(assign_node, ast.Assign) and assign_node.value is call_node
                    and len(assign_node.targets) == 1 and isinstance(assign_node.targets[0], ast.Name)
                    and store_cnts.get(assign_node.targets[0].id, 0) == 1
                    and assign_node.targets[0].id not in fn_params):
                local_session_vars.add(assign_node.targets[0].id)
            else:
                evidence_session_open = True
        for svar in local_session_vars:
            reg_count = 0
            for sub in exec_nodes:
                if not (isinstance(sub, ast.Name) and sub.id == svar and isinstance(sub.ctx, ast.Load)):
                    continue
                p_attr = parent_map.get(id(sub))
                p_call = parent_map.get(id(p_attr)) if p_attr is not None else None
                if not (isinstance(p_attr, ast.Attribute) and p_attr.value is sub
                        and isinstance(p_call, ast.Call) and p_call.func is p_attr
                        and p_attr.attr in {"register", "evaluate"}):
                    evidence_session_open = True
                    continue
                if p_attr.attr == "register":
                    if (len(p_call.args) != 1 or p_call.keywords
                            or isinstance(p_call.args[0], ast.Starred)):
                        evidence_session_open = True
                        continue
                    arg0 = p_call.args[0]
                    if isinstance(arg0, ast.Call):
                        mech_res = _resolve_local_def(cur_rel, arg0.func)
                        if mech_res is None or not _is_closed_bundled_class(mech_res[0], mech_res[1], mech_res[2]):
                            evidence_session_open = True
                            continue
                        enqueue_symbol(mech_res[0], mech_res[1])
                        reg_count += 1
                        continue
                    reg_idx = top_stmt_idx.get(id(p_call))
                    expr_d = _sc_dotted(arg0)
                    expr_stmt = parent_map.get(id(p_call))
                    prev_stmt = (
                        stmt_prev.get(id(expr_stmt))
                        if isinstance(expr_stmt, ast.Expr) and expr_stmt.value is p_call
                        else None
                    )
                    target_ok = False
                    if expr_d is not None and reg_idx is not None:
                        if "." not in expr_d:
                            target_ok = (
                                expr_d not in cur_aliases
                                and expr_d not in cur_info["module_containers"]
                                and store_cnts.get(expr_d, 0) == 0
                            )
                        elif expr_d.count(".") == 1:
                            ebase, eattr = expr_d.split(".")
                            dc_entry = fn_early_dc.get(ebase)
                            target_ok = (
                                dc_entry is not None
                                and dc_entry[0] < reg_idx
                                and eattr in dc_entry[1]
                                and store_cnts.get(ebase, 0) == 0
                            )
                    guarded_cls: str | None = None
                    if (target_ok and isinstance(prev_stmt, ast.If) and not prev_stmt.orelse
                            and len(prev_stmt.body) == 1 and isinstance(prev_stmt.body[0], (ast.Raise, ast.Return))
                            and isinstance(prev_stmt.test, ast.BoolOp) and isinstance(prev_stmt.test.op, ast.Or)
                            and len(prev_stmt.test.values) == 2
                            and _es_unshadowed("type") and _es_unshadowed("vars")):
                        v0, v1 = prev_stmt.test.values
                        if (isinstance(v0, ast.Compare) and len(v0.ops) == 1 and isinstance(v0.ops[0], ast.IsNot)
                                and len(v0.comparators) == 1 and isinstance(v0.comparators[0], ast.Name)
                                and isinstance(v0.left, ast.Call) and not v0.left.keywords
                                and isinstance(v0.left.func, ast.Name) and v0.left.func.id == "type"
                                and len(v0.left.args) == 1 and not isinstance(v0.left.args[0], ast.Starred)
                                and _sc_dotted(v0.left.args[0]) == expr_d
                                and isinstance(v1, ast.Call) and not v1.keywords
                                and isinstance(v1.func, ast.Name) and v1.func.id == "vars"
                                and len(v1.args) == 1 and not isinstance(v1.args[0], ast.Starred)
                                and _sc_dotted(v1.args[0]) == expr_d):
                            guarded_cls = v0.comparators[0].id
                    if guarded_cls is not None and store_cnts.get(guarded_cls, 0) == 0 and guarded_cls not in fn_params:
                        mech_res = _resolve_local_def(cur_rel, ast.Name(id=guarded_cls, ctx=ast.Load()))
                        if (mech_res is not None
                                and _is_closed_bundled_class(mech_res[0], mech_res[1], mech_res[2])
                                and _is_clean_plain_bundled_cls(cur_rel, guarded_cls)):
                            enqueue_symbol(mech_res[0], mech_res[1])
                            reg_count += 1
                            continue
                    evidence_session_open = True
                    continue
            if reg_count == 0:
                evidence_session_open = True

    def _audit_retained_selection_in_node(cur_rel: str, cur_node: ast.AST | None, cur_aliases: dict[str, str]) -> None:
        nonlocal rs_referenced, rs_open
        if cur_rel == rs_rel:
            return
        if cur_node is None:
            cur_info = loaded[cur_rel]
            for stmt in cur_info["tree"].body:
                if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                for sub in ast.walk(stmt):
                    fqn = _expr_fqn(sub, cur_aliases) if isinstance(sub, (ast.Name, ast.Attribute)) else None
                    if fqn is not None and fqn.startswith(rs_fqn_prefix) and fqn.removeprefix(rs_fqn_prefix) in rs_pos_error_idx:
                        rs_referenced = True
                        rs_open = True
            return
        if isinstance(cur_node, ast.ClassDef):
            for stmt in cur_node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for sub in ast.walk(stmt):
                    fqn = _expr_fqn(sub, cur_aliases) if isinstance(sub, (ast.Name, ast.Attribute)) else None
                    if fqn is not None and fqn.startswith(rs_fqn_prefix) and fqn.removeprefix(rs_fqn_prefix) in rs_pos_error_idx:
                        rs_referenced = True
                        rs_open = True
            return
        if not isinstance(cur_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        parent_map: dict[int, ast.AST] = {}
        for sub in ast.walk(cur_node):
            for ch in ast.iter_child_nodes(sub):
                parent_map[id(ch)] = sub
        exec_nodes = _sc_walk_body(cur_node, skip_annotations=bool(loaded[cur_rel].get("future_annotations", False)))
        for sub in exec_nodes:
            if not isinstance(sub, (ast.Name, ast.Attribute)):
                continue
            if isinstance(sub, ast.Name) and isinstance(parent_map.get(id(sub)), ast.Attribute) and parent_map[id(sub)].value is sub:
                continue
            fqn = _expr_fqn(sub, cur_aliases)
            if fqn is None or not fqn.startswith(rs_fqn_prefix):
                continue
            target_fn = fqn.removeprefix(rs_fqn_prefix)
            if target_fn not in rs_pos_error_idx:
                continue
            rs_referenced = True
            call_node = parent_map.get(id(sub))
            if not (isinstance(call_node, ast.Call) and call_node.func is sub):
                rs_open = True
                continue
            if (any(isinstance(a, ast.Starred) for a in call_node.args)
                    or any(kw.arg is None for kw in call_node.keywords)):
                rs_open = True
                continue
            kw_map = {kw.arg: kw.value for kw in call_node.keywords if kw.arg is not None}
            pos_idx = rs_pos_error_idx[target_fn]
            err_expr = kw_map.get("error_type")
            if err_expr is None and pos_idx is not None and len(call_node.args) > pos_idx:
                err_expr = call_node.args[pos_idx]
            if err_expr is None or not _is_closed_value_error_class(cur_rel, err_expr):
                rs_open = True
                continue
            if target_fn == "policy":
                cd_expr = kw_map.get("current_digest")
                if cd_expr is None:
                    rs_open = True
                    continue
                if isinstance(cd_expr, ast.Lambda):
                    la = cd_expr.args
                    if (la.posonlyargs or la.args or la.kwonlyargs or la.vararg or la.kwarg
                            or not isinstance(cd_expr.body, ast.Call)
                            or any(isinstance(a, ast.Starred) for a in cd_expr.body.args)
                            or any(kw.arg is None for kw in cd_expr.body.keywords)):
                        rs_open = True
                        continue
                    fn_res = _resolve_local_def(cur_rel, cd_expr.body.func)
                    if fn_res is None or not isinstance(fn_res[2], (ast.FunctionDef, ast.AsyncFunctionDef)):
                        rs_open = True
                        continue
                    enqueue_symbol(fn_res[0], fn_res[1])
                else:
                    fn_res = _resolve_local_def(cur_rel, cd_expr)
                    if fn_res is None or not isinstance(fn_res[2], (ast.FunctionDef, ast.AsyncFunctionDef)):
                        rs_open = True
                        continue
                    enqueue_symbol(fn_res[0], fn_res[1])

    def _enqueue_evidence_session(mode: str) -> None:
        nonlocal evidence_session_enqueued_mode
        if evidence_session_enqueued_mode == "open":
            return
        if evidence_session_enqueued_mode == mode:
            return
        load_mod(evidence_rel)
        ev_info = loaded.get(evidence_rel)
        if ev_info is None:
            open_sites.add((evidence_rel, 390, "open_mechanism_dispatch", "VerificationSession"))
            evidence_session_enqueued_mode = "open"
            return
        vs_node = ev_info["toplevel"].get("VerificationSession")
        if not isinstance(vs_node, ast.ClassDef):
            open_sites.add((evidence_rel, 390, "open_mechanism_dispatch", "VerificationSession"))
            evidence_session_enqueued_mode = "open"
            return
        evidence_session_enqueued_mode = mode
        if (evidence_rel, id(vs_node)) not in visited:
            visited.add((evidence_rel, id(vs_node)))
            queue.append((evidence_rel, vs_node, vs_node, vs_node.name))
        if mode == "open":
            open_sites.add((evidence_rel, 390, "open_mechanism_dispatch", "VerificationSession"))
        for member in vs_node.body:
            if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if mode == "closed" and member.name not in evidence_closed_methods:
                    continue
                if (evidence_rel, id(member)) not in visited:
                    visited.add((evidence_rel, id(member)))
                    queue.append((evidence_rel, member, vs_node, vs_node.name + "." + member.name))

    def enqueue_symbol(rel: str, name: str) -> None:
        nonlocal evidence_session_referenced, evidence_session_open
        info = loaded.get(rel)
        if info is None:
            return
        if rel == evidence_rel and name == "VerificationSession":
            evidence_session_referenced = True
            if evidence_session_open:
                _enqueue_evidence_session("open")
            return
        node = info["toplevel"].get(name)
        if node is None:
            alias_target = info["aliases"].get(name)
            if alias_target is not None and _is_local_pkg(alias_target):
                resolved = resolve_and_load(rel, alias_target, 0)
                if resolved is not None and resolved[1]:
                    enqueue_symbol(resolved[0], resolved[1][0])
            return
        if isinstance(node, ast.ClassDef):
            if (rel, id(node)) not in visited:
                visited.add((rel, id(node)))
                queue.append((rel, node, node, node.name))
                for base in node.bases:
                    if isinstance(base, ast.Name):
                        enqueue_symbol(rel, base.id)
                    else:
                        base_dotted = _sc_dotted(base)
                        if base_dotted is not None:
                            bhead, _, brest = base_dotted.partition(".")
                            if bhead in info["aliases"]:
                                full_base = info["aliases"][bhead] + ("." + brest if brest else "")
                                if _is_local_pkg(full_base):
                                    res_base = resolve_and_load(rel, full_base, getattr(base, "lineno", 0))
                                    if res_base is not None and res_base[1]:
                                        enqueue_symbol(res_base[0], res_base[1][0])
                for member in node.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if (rel, id(member)) not in visited:
                            visited.add((rel, id(member)))
                            queue.append((rel, member, node, node.name + "." + member.name))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if (rel, id(node)) not in visited:
                visited.add((rel, id(node)))
                queue.append((rel, node, None, node.name))

    for rel in sorted_paths:
        load_mod(rel)
        info = loaded.get(rel)
        if info is None:
            continue
        for name in info["toplevel"]:
            enqueue_symbol(rel, name)
        all_names: list[str] | None = None
        for stmt in info["tree"].body:
            if (isinstance(stmt, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets)):
                if (isinstance(stmt.value, (ast.List, ast.Tuple))
                        and all(isinstance(e, ast.Constant) and type(e.value) is str for e in stmt.value.elts)):
                    all_names = [e.value for e in stmt.value.elts if isinstance(e, ast.Constant) and type(e.value) is str]
                else:
                    open_sites.add((rel, stmt.lineno, "dynamic_all", "__all__"))
        if all_names is not None:
            for name in all_names:
                alias_val = info["aliases"].get(name)
                if alias_val in {evidence_session_fqn, evidence_mech_fqn}:
                    evidence_session_referenced = True
                    evidence_session_open = True
                if alias_val is not None and alias_val.startswith(rs_fqn_prefix):
                    rs_referenced = True
                    rs_open = True
                enqueue_symbol(rel, name)
        elif rel.endswith("/__init__.py"):
            for name in info["aliases"]:
                if not name.startswith("_"):
                    alias_val = info["aliases"].get(name)
                    if alias_val in {evidence_session_fqn, evidence_mech_fqn}:
                        evidence_session_referenced = True
                        evidence_session_open = True
                    if alias_val is not None and alias_val.startswith(rs_fqn_prefix):
                        rs_referenced = True
                        rs_open = True
                    enqueue_symbol(rel, name)

    while True:
      while queue:
        if fail_fast and open_sites:
            break
        rel, root_node, cls_node, fn_name = queue.pop()
        info = loaded[rel]
        aliases = info["aliases"]
        top_map = info["toplevel"]
        mod_containers = info["module_containers"]
        stored_callables = info["stored_callables"]
        skip_ann = bool(info.get("future_annotations", False))
        if root_node is None:
            nodes = _sc_exec_nodes(info["tree"], skip_annotations=skip_ann, include_bases=False, aliases=aliases)
            safe_set: set[int] = set()
            safe_get: set[int] = set()
            safe_enum: set[int] = set()
            # For class definitions at module level, always inspect base-class creation hooks
            # (__init_subclass__, __set_name__, __prepare__, and metaclass subclasses of type)
            # without enqueuing unrelated runtime methods on uninstantiated base classes.
            base_stack: list[tuple[str, ast.AST]] = [
                (rel, base) for item in nodes if isinstance(item, ast.ClassDef) for base in item.bases
            ]
            seen_base_hooks: set[tuple[str, int]] = set()
            while base_stack:
                b_rel, b_expr = base_stack.pop()
                b_info = loaded.get(b_rel)
                if b_info is None:
                    continue
                b_dotted = _sc_dotted(b_expr)
                if b_dotted is None:
                    continue
                t_rel, t_name = b_rel, b_dotted
                if "." not in b_dotted and b_dotted in b_info["toplevel"]:
                    pass
                else:
                    bh, _, br = b_dotted.partition(".")
                    b_aliases = b_info["aliases"]
                    if bh in b_aliases:
                        full_b = b_aliases[bh] + ("." + br if br else "")
                        if _is_local_pkg(full_b):
                            res_b = resolve_and_load(b_rel, full_b, getattr(b_expr, "lineno", 0))
                            if res_b is not None and res_b[1]:
                                t_rel, t_name = res_b[0], res_b[1][0]
                            else:
                                continue
                        else:
                            continue
                    else:
                        continue
                t_info = loaded.get(t_rel)
                if t_info is None:
                    continue
                t_node = t_info["toplevel"].get(t_name)
                if not isinstance(t_node, ast.ClassDef):
                    enqueue_symbol(t_rel, t_name)
                    continue
                if (t_rel, id(t_node)) in seen_base_hooks:
                    continue
                seen_base_hooks.add((t_rel, id(t_node)))
                is_meta = any(
                    isinstance(tb, ast.Name) and tb.id == "type" for tb in t_node.bases
                ) or bool(t_node.keywords)
                if is_meta:
                    enqueue_symbol(t_rel, t_name)
                    continue
                for member in t_node.body:
                    if (isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and member.name in {"__init_subclass__", "__set_name__", "__prepare__"}):
                        if (t_rel, id(member)) not in visited:
                            visited.add((t_rel, id(member)))
                            queue.append((t_rel, member, t_node, t_node.name + "." + member.name))
                for tb in t_node.bases:
                    base_stack.append((t_rel, tb))
        elif isinstance(root_node, ast.ClassDef):
            nodes = _sc_class_header_nodes(root_node, skip_annotations=skip_ann, include_bases=True, aliases=aliases)
            safe_set, safe_get, safe_enum = set(), set(), set()
        else:
            nodes = _sc_walk_body(root_node, skip_annotations=skip_ann)
            safe_set, safe_get, safe_enum = _sc_collect_safe_sites(
                root_node, cls_node, fn_name, top_map, aliases,
                is_bundled_frozen_dc=lambda cname, _r=rel: _is_clean_bundled_frozen_dc(_r, cname),
                resolve_bundled_module_getter=lambda gname, _r=rel: _resolve_bundled_module_getter(_r, gname),
                is_safe_bundled_module_attr=_is_safe_bundled_module_attr,
                is_proven_enum_field_return=_is_proven_enum_field_return,
                tree=info["tree"],
                is_clean_plain_bundled_cls=lambda cname, _r=rel: _is_clean_plain_bundled_cls(_r, cname),
                bundled_frozen_dc_fields=lambda cname, _r=rel: _resolve_clean_bundled_frozen_dc_fields(_r, cname),
                module_containers=mod_containers,
            )
        _audit_evidence_session_in_node(rel, root_node, aliases)
        _audit_retained_selection_in_node(rel, root_node, aliases)

        # Collect parameter names across the function and any nested defs/lambdas.
        params: set[str] = set()
        if root_node is not None and not isinstance(root_node, ast.ClassDef):
            for sub in nodes:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    arg_spec = sub.args
                    params.update(
                        item.arg for item in (*arg_spec.posonlyargs, *arg_spec.args, *arg_spec.kwonlyargs)
                    )
                    if arg_spec.vararg is not None:
                        params.add(arg_spec.vararg.arg)
                    if arg_spec.kwarg is not None:
                        params.add(arg_spec.kwarg.arg)

        which_names: set[str] = set()
        for node in nodes:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                which_dotted = _sc_dotted(node.value.func)
                if (which_dotted is not None and which_dotted.partition(".")[2] == "which"
                        and node.value.args and isinstance(node.value.args[0], ast.Constant)
                        and type(node.value.args[0].value) is str):
                    which_names.update(t.id for t in node.targets if isinstance(t, ast.Name))

        in_function = root_node is not None and not isinstance(root_node, ast.ClassDef)

        def _ensure_pure_ok() -> tuple[ast.ClassDef, frozenset[int]] | None:
            if _OBJECT_KIND_ENUM_REL not in loaded:
                load_mod(_OBJECT_KIND_ENUM_REL)
            return _sc_pure_namespace_object_kind_enum(
                _OBJECT_KIND_ENUM_REL, loaded.get(_OBJECT_KIND_ENUM_REL),
            )

        pure_ok_pair = (
            _sc_pure_namespace_object_kind_enum(_OBJECT_KIND_ENUM_REL, loaded.get(_OBJECT_KIND_ENUM_REL))
            if rel == _OBJECT_KIND_ENUM_REL
            else None
        )
        exempt_ok_target_ids: frozenset[int] = (
            pure_ok_pair[1]
            if pure_ok_pair is not None and rel == _OBJECT_KIND_ENUM_REL and (root_node is None or root_node is pure_ok_pair[0])
            else frozenset()
        )
        if root_node is None and rel not in owned_paths_set:
            unreferenced_exempt = _sc_unreferenced_inert_class_vocab_targets(info)
            if unreferenced_exempt:
                exempt_ok_target_ids = exempt_ok_target_ids | unreferenced_exempt
        call_func_ids = {id(n.func) for n in nodes if isinstance(n, ast.Call)}
        local_assigned: set[str] = set()
        if in_function:
            for sub in nodes:
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                    local_assigned.add(sub.id)
                elif isinstance(sub, ast.ExceptHandler) and isinstance(sub.name, str):
                    local_assigned.add(sub.name)
                elif isinstance(sub, (ast.Import, ast.ImportFrom)):
                    for imp_alias in sub.names:
                        local_assigned.add(imp_alias.asname or imp_alias.name.split(".")[0])
                elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and sub is not root_node:
                    local_assigned.add(sub.name)
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    resolve_and_load(rel, alias.name, node.lineno)
            elif isinstance(node, ast.ImportFrom):
                target_mod = _sc_rel_target(rel, node.level, node.module or "") if node.level else (node.module or "")
                if not target_mod:
                    open_sites.add((rel, node.lineno, "import_escapes_root", ""))
                    continue
                if any(alias.name == "*" for alias in node.names):
                    open_sites.add((rel, node.lineno, "star_import", target_mod))
                    continue
                resolve_and_load(rel, target_mod, node.lineno)
                if target_mod == "verifier":
                    for alias in node.names:
                        if alias.name in lazy_exports:
                            open_sites.add((rel, node.lineno, "lazy_export_escape", alias.name))
                if _is_local_pkg(target_mod):
                    for alias in node.names:
                        mr = mod_rel(target_mod + "." + alias.name)
                        if mr is not None:
                            load_mod(mr)
            elif isinstance(node, ast.Attribute):
                if node.attr in _SYMBOL_CLOSURE_DUNDER_DYNAMIC and id(node) not in safe_set:
                    open_sites.add((rel, node.lineno, "dynamic_introspection", node.attr))
                if not _sc_is_pure_object_kind_attr(
                    node, rel, aliases, params, local_assigned, call_func_ids, _ensure_pure_ok,
                ):
                    for vocab_kind in records_review._vocabulary_kinds(node.attr):
                        vocab.add(vocab_kind)
                attr_dotted = _sc_dotted(node)
                if attr_dotted is not None:
                    head, _, rest = attr_dotted.partition(".")
                    if head == "verifier" and rest.split(".")[0] in lazy_exports:
                        open_sites.add((rel, node.lineno, "lazy_export_escape", rest))
                    resolved_attr = (aliases[head] + ("." + rest if rest else "")) if head in aliases else attr_dotted
                    if resolved_attr in _SYMBOL_CLOSURE_DYNAMIC_DOTTED or resolved_attr.startswith("builtins."):
                        open_sites.add((rel, node.lineno, "dynamic_introspection", resolved_attr))
                    if head in aliases and _is_local_pkg(resolved_attr):
                        res = resolve_and_load(rel, resolved_attr, node.lineno)
                        if res is not None and res[1]:
                            enqueue_symbol(res[0], res[1][0])
            elif isinstance(node, ast.Name):
                if id(node) not in exempt_ok_target_ids:
                    for vocab_kind in records_review._vocabulary_kinds(node.id):
                        vocab.add(vocab_kind)
                if isinstance(node.ctx, ast.Load):
                    alias_val = aliases.get(node.id)
                    if alias_val is not None and (alias_val in _SYMBOL_CLOSURE_DYNAMIC_DOTTED or alias_val.startswith("builtins.")):
                        open_sites.add((rel, node.lineno, "dynamic_introspection", alias_val))
                    if node.id in top_map:
                        enqueue_symbol(rel, node.id)
                    elif node.id in aliases and _is_local_pkg(aliases[node.id]):
                        res = resolve_and_load(rel, aliases[node.id], node.lineno)
                        if res is not None and res[1]:
                            enqueue_symbol(res[0], res[1][0])
            elif isinstance(node, ast.Global):
                write_sites.add((rel, node.lineno, "global_state", ",".join(node.names)))
            elif in_function and mod_containers and isinstance(node, (ast.Assign, ast.AugAssign, ast.Delete)):
                targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else [node.target]
                for target in targets:
                    base_target = target.value if isinstance(target, ast.Subscript) else target
                    if isinstance(base_target, ast.Name) and base_target.id in mod_containers:
                        write_sites.add((rel, node.lineno, "global_state", base_target.id))
            elif isinstance(node, ast.Call):
                if (in_function and mod_containers and isinstance(node.func, ast.Attribute)
                        and node.func.attr in _SYMBOL_CLOSURE_MUTATORS
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id in mod_containers):
                    write_sites.add((rel, node.lineno, "global_state", node.func.value.id + "." + node.func.attr))
                call_dotted = _sc_dotted(node.func)
                if call_dotted is not None:
                    head, _, rest = call_dotted.partition(".")
                    resolved_call = (aliases[head] + ("." + rest if rest else "")) if head in aliases else call_dotted
                elif isinstance(node.func, ast.Attribute):
                    resolved_call = "<expr>." + node.func.attr
                else:
                    resolved_call = None
                if resolved_call is not None and id(node.func) not in safe_set and id(node) not in safe_get:
                    verdict_pair = records_review._classify_call(
                        resolved_call, node, rel, fn_name, frozenset(which_names),
                    )
                    if verdict_pair is not None:
                        if verdict_pair[0] == "open":
                            open_sites.add((rel, node.lineno, verdict_pair[1], resolved_call))
                        elif verdict_pair[0] == "write":
                            if not (
                                _sc_is_pure_ast_dump_call(
                                    node, info["tree"], aliases, params, local_assigned,
                                )
                                or _sc_is_readonly_os_open_call(
                                    node, info["tree"], aliases, params, local_assigned,
                                    in_function, root_node,
                                )
                            ):
                                write_sites.add((rel, node.lineno, verdict_pair[1], resolved_call))
                if (isinstance(node.func, ast.Name) and node.func.id == "print"
                        and any(kw.arg == "file" for kw in node.keywords)
                        and not _sc_is_stdlib_stream_print_call(
                            node, info["tree"], aliases, params, local_assigned,
                        )):
                    write_sites.add((rel, node.lineno, "filesystem_write", "print(file=)"))
                if (isinstance(node.func, ast.Name) and node.func.id in params
                        and node.func.id not in records_review._PRIVATE_CALLABLE_NAMES
                        and id(node) not in safe_enum):
                    if (rel == rs_rel and fn_name in rs_pos_error_idx
                            and node.func.id in {"error_type", "current_digest"}):
                        deferred_rs_open.add((rel, node.lineno, "injected_callable", node.func.id))
                    else:
                        open_sites.add((rel, node.lineno, "injected_callable", node.func.id))
                if (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "self" and node.func.attr in stored_callables):
                    open_sites.add((rel, node.lineno, "injected_callable", "self." + node.func.attr))
                if (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.value.id in params and node.func.value.id != "self"):
                    param_method_calls.add(node.func.attr)
                    for m_rel, m_cls, m_fn in methods_by_name.get(node.func.attr, ()):
                        if m_rel == evidence_rel and m_cls.name == "VerificationSession":
                            evidence_session_referenced = True
                            evidence_session_open = True
                        if (m_rel, id(m_fn)) not in visited:
                            visited.add((m_rel, id(m_fn)))
                            queue.append((m_rel, m_fn, m_cls, m_cls.name + "." + m_fn.name))

      if fail_fast and open_sites:
          break
      for attr_name in tuple(param_method_calls):
          for m_rel, m_cls, m_fn in methods_by_name.get(attr_name, ()):
              if m_rel == evidence_rel and m_cls.name == "VerificationSession":
                  evidence_session_referenced = True
                  evidence_session_open = True
              if (m_rel, id(m_fn)) not in visited:
                  visited.add((m_rel, id(m_fn)))
                  queue.append((m_rel, m_fn, m_cls, m_cls.name + "." + m_fn.name))
      if queue:
          continue
      if evidence_session_referenced:
          desired_mode = "open" if evidence_session_open else "closed"
          if evidence_session_enqueued_mode != desired_mode and evidence_session_enqueued_mode != "open":
              _enqueue_evidence_session(desired_mode)
              if queue:
                  continue
      if deferred_rs_open and (rs_open or not rs_referenced):
          open_sites.update(deferred_rs_open)
      break

    closure_files = tuple(sorted((rel, item["digest"]) for rel, item in loaded.items()))
    return {
        "status": "OPEN" if open_sites else "CLOSED",
        "closure": closure_files,
        "absent": tuple(sorted(absent)),
        "open_sites": tuple(sorted(open_sites)),
        "write_sites": tuple(sorted(write_sites)),
        "vocab": frozenset(vocab),
    }


def _sc_screen_closure_sound(
    root: Path,
    closure: tuple[tuple[str, str], ...],
    kind: str,
    private_callables: frozenset[str],
) -> bool:
    """Reject dynamic dunder introspection and (for state kinds) global state mutation in closed screens."""
    check_state = kind in _SYMBOL_CLOSURE_STATE_KINDS
    for rel, digest in closure:
        if not rel.endswith(".py"):
            continue
        info = _sc_load_module(root, rel, digest, private_callables)
        if info is None:
            return False
        tree = info["tree"]
        aliases = info["aliases"]
        top_map = info["toplevel"]
        safe_set: set[int] = set()
        for cls_node in (node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)):
            if _sc_is_frozen_dataclass(cls_node):
                for member in cls_node.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name in {"__post_init__", "__init__"}:
                        ss, _, _ = _sc_collect_safe_sites(
                            member, cls_node, cls_node.name + "." + member.name, top_map, aliases,
                            tree=tree,
                        )
                        safe_set.update(ss)
        init_ids = {id(n) for n in _sc_exec_nodes(tree)} if check_state and info["module_containers"] else set()
        mod_containers = info["module_containers"]
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                if node.attr in _SYMBOL_CLOSURE_DUNDER_DYNAMIC and id(node) not in safe_set:
                    return False
                attr_dotted = _sc_dotted(node)
                if attr_dotted is not None:
                    head, _, rest = attr_dotted.partition(".")
                    resolved = (aliases[head] + ("." + rest if rest else "")) if head in aliases else attr_dotted
                    if resolved in _SYMBOL_CLOSURE_DYNAMIC_DOTTED or resolved.startswith("builtins."):
                        return False
            elif (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                    and (alias_val := aliases.get(node.id)) is not None
                    and (alias_val in _SYMBOL_CLOSURE_DYNAMIC_DOTTED or alias_val.startswith("builtins."))):
                return False
            elif check_state and isinstance(node, ast.Global):
                return False
            elif check_state and mod_containers and id(node) not in init_ids:
                if isinstance(node, (ast.Assign, ast.AugAssign, ast.Delete)):
                    targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else [node.target]
                    for target in targets:
                        base_target = target.value if isinstance(target, ast.Subscript) else target
                        if isinstance(base_target, ast.Name) and base_target.id in mod_containers:
                            return False
                elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in _SYMBOL_CLOSURE_MUTATORS
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id in mod_containers):
                    return False
    return True


_OBJECT_KIND_ENUM_REL = "src/verifier/core/namespace.py"
_OBJECT_KIND_ENUM_EXEMPT_MEMBERS = frozenset({"AGENT", "HARNESS"})


def _sc_pure_namespace_object_kind_enum(
    rel: str,
    info: dict[str, Any] | None,
) -> tuple[ast.ClassDef, frozenset[int]] | None:
    """Return ObjectKind and its exempt enum-member target node ids only when pure."""
    if rel != _OBJECT_KIND_ENUM_REL or info is None:
        return None
    cls = info["toplevel"].get("ObjectKind")
    if not isinstance(cls, ast.ClassDef) or cls.decorator_list or cls.keywords:
        return None
    aliases = info["aliases"]
    if len(cls.bases) != 2:
        return None
    base_names = [_sc_dotted(base) for base in cls.bases]
    if base_names[0] != "str" or "str" in aliases or "str" in info["toplevel"]:
        return None
    enum_base = base_names[1]
    if enum_base is None:
        return None
    eb_head, _, eb_rest = enum_base.partition(".")
    resolved_enum = (aliases[eb_head] + ("." + eb_rest if eb_rest else "")) if eb_head in aliases else enum_base
    if resolved_enum != "enum.Enum":
        return None
    for stmt in info["tree"].body:
        if stmt is cls:
            continue
        if isinstance(stmt, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == "ObjectKind" for t in stmt.targets):
                return None
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == "ObjectKind":
                return None
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and stmt.name == "ObjectKind":
            return None
    exempt_ids: set[int] = set()
    member_count = 0
    for stmt in cls.body:
        if (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                and type(stmt.value.value) is str):
            continue
        if (not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1
                or not isinstance(stmt.targets[0], ast.Name)
                or not isinstance(stmt.value, ast.Constant)
                or type(stmt.value.value) is not str):
            return None
        target = stmt.targets[0]
        if not (target.id.isascii() and target.id.isupper() and stmt.value.value == target.id):
            return None
        member_count += 1
        if target.id in _OBJECT_KIND_ENUM_EXEMPT_MEMBERS:
            exempt_ids.add(id(target))
    if member_count == 0:
        return None
    return cls, frozenset(exempt_ids)


def _sc_is_pure_object_kind_attr(
    node: ast.Attribute,
    rel: str,
    aliases: dict[str, str],
    params: set[str],
    local_assigned: set[str],
    call_func_ids: set[int],
    ensure_pure_ok: Any,
) -> bool:
    """Return True only for a non-called, unshadowed read of verified ObjectKind.AGENT/HARNESS."""
    if (node.attr not in _OBJECT_KIND_ENUM_EXEMPT_MEMBERS
            or not isinstance(node.ctx, ast.Load)
            or id(node) in call_func_ids):
        return False
    value_dotted = _sc_dotted(node.value)
    if value_dotted is None:
        return False
    head, _, rest = value_dotted.partition(".")
    if head in params or head in local_assigned:
        return False
    if rel == _OBJECT_KIND_ENUM_REL and value_dotted == "ObjectKind":
        return bool(ensure_pure_ok())
    if head not in aliases:
        return False
    resolved = aliases[head] + ("." + rest if rest else "")
    if resolved != "verifier.core.namespace.ObjectKind":
        return False
    return bool(ensure_pure_ok())


def _sc_unreferenced_inert_class_vocab_targets(
    info: dict[str, Any],
) -> frozenset[int]:
    """Return inert field and enum-member targets on unreferenced module-level classes.

    Used only during top-level module loading of a non-owned dependency.  If the
    class is owned or reached by any symbol reference, ``enqueue_symbol`` queues
    the class itself so every field and member name is still scanned for
    vocabulary.
    """
    # ``info`` is the cached, unchanged load of one module's exact bytes, so the
    # answer is kept on it and computed once per load.
    cached = info.get("_sc_unreferenced_inert_class_vocab_targets")
    if cached is not None:
        return cached
    result = _sc_unreferenced_inert_class_vocab_targets_uncached(info)
    info["_sc_unreferenced_inert_class_vocab_targets"] = result
    return result


def _sc_unreferenced_inert_class_vocab_targets_uncached(
    info: dict[str, Any],
) -> frozenset[int]:
    tree = info["tree"]
    aliases = info["aliases"]
    top_map = info["toplevel"]
    future_ann = bool(info.get("future_annotations", False))
    exempt: set[int] = set()
    rebound_names, rebound_attrs = _sc_inert_header_rebindings(tree)
    for stmt in tree.body:
        if not isinstance(stmt, ast.ClassDef) or stmt.keywords:
            continue
        if not stmt.decorator_list and len(stmt.bases) == 2:
            base_names = [_sc_dotted(base) for base in stmt.bases]
            if (base_names[0] == "str"
                    and "str" not in aliases
                    and "str" not in top_map
                    and "str" not in rebound_names
                    and base_names[1] is not None):
                eb_head, _, eb_rest = base_names[1].partition(".")
                if eb_rest:
                    enum_ok = (
                        eb_rest == "Enum"
                        and _sc_unshadowed_import_target(
                            eb_head, tree, aliases, set(), set(), frozenset({"enum"}),
                        ) == "enum"
                    )
                else:
                    enum_ok = (
                        _sc_unshadowed_import_target(
                            eb_head, tree, aliases, set(), set(), frozenset({"enum.Enum"}),
                        ) == "enum.Enum"
                    )
                if enum_ok and eb_head not in rebound_names and "Enum" not in rebound_attrs:
                    enum_ids: list[int] = []
                    pure_enum = True
                    for member in stmt.body:
                        if (isinstance(member, ast.Expr)
                                and isinstance(member.value, ast.Constant)
                                and type(member.value.value) is str):
                            continue
                        if (isinstance(member, ast.Assign)
                                and len(member.targets) == 1
                                and isinstance(member.targets[0], ast.Name)
                                and isinstance(member.value, ast.Constant)
                                and type(member.value.value) is str
                                and member.targets[0].id.isascii()
                                and member.targets[0].id.isupper()
                                and member.value.value == member.targets[0].id):
                            enum_ids.append(id(member.targets[0]))
                        else:
                            pure_enum = False
                            break
                    if pure_enum and enum_ids:
                        exempt.update(enum_ids)
                        continue
        if (future_ann
                and (not stmt.bases
                     or all(_sc_is_inert_same_module_base(
                         base, tree, aliases, top_map, rebound_names,
                     ) for base in stmt.bases))
                and len(stmt.decorator_list) == 1
                and isinstance(stmt.decorator_list[0], ast.Call)):
            dec = stmt.decorator_list[0]
            dec_dotted = _sc_dotted(dec.func)
            if dec_dotted is not None and not dec.args:
                dh, _, dr = dec_dotted.partition(".")
                if dr:
                    dc_ok = (
                        dr == "dataclass"
                        and _sc_unshadowed_import_target(
                            dh, tree, aliases, set(), set(), frozenset({"dataclasses"}),
                        ) == "dataclasses"
                    )
                else:
                    dc_ok = (
                        _sc_unshadowed_import_target(
                            dh, tree, aliases, set(), set(), frozenset({"dataclasses.dataclass"}),
                        ) == "dataclasses.dataclass"
                    )
                kw_ok = (
                    dc_ok and dh not in rebound_names and "dataclass" not in rebound_attrs
                    and any(
                        kw.arg == "frozen"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                        for kw in dec.keywords
                    )
                    and all(
                        kw.arg is not None
                        and isinstance(kw.value, ast.Constant)
                        and type(kw.value.value) is bool
                        for kw in dec.keywords
                    )
                )
                if not kw_ok:
                    continue
                # Class bodies execute at import time. A sibling expression can
                # consume a field name even if no caller ever refers to the class.
                fields: list[int] = []
                for member in stmt.body:
                    if (isinstance(member, ast.Expr) and isinstance(member.value, ast.Constant)
                            and type(member.value.value) is str):
                        continue
                    if not (isinstance(member, ast.AnnAssign) and member.simple
                            and isinstance(member.target, ast.Name)
                            and not member.target.id.startswith("__")):
                        break
                    if not _sc_is_inert_literal_default(member.value):
                        break
                    fields.append(id(member.target))
                else:
                    exempt.update(fields)
    return frozenset(exempt)


_SC_INERT_BASE_FORBIDDEN_METHODS = frozenset({
    "__init_subclass__", "__set_name__", "__prepare__",
    "__new__", "__init__", "__get__", "__set__", "__delete__",
})


def _sc_is_inert_literal_default(val: ast.AST | None) -> bool:
    """Return True only when an annotation/parameter default is None, empty tuple, or a scalar literal."""
    return (
        val is None
        or (
            isinstance(val, ast.Constant)
            and type(val.value) in (str, int, float, bool, bytes, type(None))
        )
        or (isinstance(val, ast.Tuple) and not val.elts)
    )


def _sc_count_module_name_bindings(tree: ast.Module, name: str) -> int:
    """Count every assignment, definition, pattern, global, or import binding of ``name`` in ``tree``."""
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) and node.id == name:
            count += 1
        elif (
            isinstance(
                node,
                (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar),
            )
            and node.name == name
        ):
            count += 1
        elif isinstance(node, ast.MatchMapping) and node.rest == name:
            count += 1
        elif isinstance(node, ast.Global) and name in node.names:
            count += 1
        elif isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) == name:
            count += 1
    return count


def _sc_is_inert_same_module_base(
    base: ast.AST,
    tree: ast.Module,
    aliases: dict[str, str],
    top_map: dict[str, ast.AST],
    rebound_names: set[str],
) -> bool:
    """Return True only for an unshadowed, hook-free, no-base plain class defined once in ``tree``."""
    if not isinstance(base, ast.Name) or base.id in aliases:
        return False
    bcls = top_map.get(base.id)
    if (
        not isinstance(bcls, ast.ClassDef)
        or bcls.bases
        or bcls.keywords
        or bcls.decorator_list
        or _sc_count_module_name_bindings(tree, base.id) != 1
    ):
        return False
    for member in bcls.body:
        if (
            isinstance(member, ast.Expr)
            and isinstance(member.value, ast.Constant)
            and type(member.value.value) is str
        ):
            continue
        if isinstance(member, ast.Pass):
            continue
        if not isinstance(member, ast.FunctionDef) or member.name in _SC_INERT_BASE_FORBIDDEN_METHODS:
            return False
        for dec in member.decorator_list:
            if not (
                isinstance(dec, ast.Name)
                and dec.id in {"classmethod", "staticmethod"}
                and dec.id not in aliases
                and dec.id not in top_map
                and dec.id not in rebound_names
            ):
                return False
        for default in (*member.args.defaults, *member.args.kw_defaults):
            if default is not None and not _sc_is_inert_literal_default(default):
                return False
    return True


def _sc_inert_header_rebindings(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Collect possible shadowing of class header names, including conditional bindings."""
    names: set[str] = set()
    attributes: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            attributes.add(node.attr)
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef,
                               ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
        elif isinstance(node, ast.Global):
            names.update(node.names)
        elif isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) == "str":
            names.add("str")
    return names, attributes


_SYMBOL_CLOSURE_READONLY_OS_OPEN_FLAGS = frozenset({
    "O_RDONLY", "O_BINARY", "O_NONBLOCK", "O_NOFOLLOW", "O_CLOEXEC",
})
_SYMBOL_CLOSURE_STDLIB_STREAMS = frozenset({"sys.stderr", "sys.stdout"})


def _sc_name_rebound_at_module_level(tree: ast.Module, name: str) -> bool:
    """Return True if module top-level code defines or assigns ``name``."""
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and stmt.name == name:
            return True
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if any(isinstance(sub, ast.Name) and sub.id == name for sub in ast.walk(target)):
                    return True
        elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
            if any(isinstance(sub, ast.Name) and sub.id == name for sub in ast.walk(stmt.target)):
                return True
    return False


def _sc_unshadowed_import_target(
    head: str,
    tree: ast.Module,
    aliases: dict[str, str],
    params: set[str],
    local_assigned: set[str],
    expected_targets: frozenset[str],
) -> str | None:
    """Return the unique unshadowed import target for ``head`` when strictly in ``expected_targets``."""
    target = aliases.get(head)
    if (target not in expected_targets or head in params or head in local_assigned
            or _sc_name_rebound_at_module_level(tree, head)):
        return None
    seen_targets = _sc_import_bindings(tree).get(head, frozenset())
    if seen_targets is None:
        return None
    return target if seen_targets == {target} else None


# Every import binding in a module tree, by the name it binds: the set of import
# targets that bind it, or None when any binding of it is relative, has no module
# or is a star import.  Trees are kept unchanged for as long as they are cached,
# so the index is built once per tree object and dropped with the tree.
_SC_IMPORT_BINDINGS: "weakref.WeakKeyDictionary[ast.Module, dict[str, frozenset[str] | None]]" = (
    weakref.WeakKeyDictionary()
)


def _sc_import_bindings(tree: ast.Module) -> dict[str, frozenset[str] | None]:
    cached = _SC_IMPORT_BINDINGS.get(tree)
    if cached is not None:
        return cached
    targets: dict[str, set[str]] = {}
    refused: set[str] = set()
    for sub in ast.walk(tree):
        if isinstance(sub, ast.Import):
            for alias in sub.names:
                bound = alias.asname or alias.name.split(".")[0]
                targets.setdefault(bound, set()).add(
                    alias.name if alias.asname else alias.name.split(".")[0])
        elif isinstance(sub, ast.ImportFrom):
            for alias in sub.names:
                bound = alias.asname or alias.name
                if sub.level or not sub.module or alias.name == "*":
                    refused.add(bound)
                else:
                    targets.setdefault(bound, set()).add(sub.module + "." + alias.name)
    index: dict[str, frozenset[str] | None] = {
        name: frozenset(found) for name, found in targets.items()}
    for name in refused:
        index[name] = None
    _SC_IMPORT_BINDINGS[tree] = index
    return index


def _sc_is_pure_ast_dump_call(
    node: ast.Call,
    tree: ast.Module,
    aliases: dict[str, str],
    params: set[str],
    local_assigned: set[str],
) -> bool:
    """Return True only for an unshadowed call to standard-library ``ast.dump``."""
    call_dotted = _sc_dotted(node.func)
    if call_dotted is None:
        return False
    head, _, rest = call_dotted.partition(".")
    if rest == "dump":
        return _sc_unshadowed_import_target(
            head, tree, aliases, params, local_assigned, frozenset({"ast"}),
        ) == "ast"
    if not rest:
        return _sc_unshadowed_import_target(
            head, tree, aliases, params, local_assigned, frozenset({"ast.dump"}),
        ) == "ast.dump"
    return False


def _sc_is_readonly_os_open_call(
    node: ast.Call,
    tree: ast.Module,
    aliases: dict[str, str],
    params: set[str],
    local_assigned: set[str],
    in_function: bool,
    root_node: ast.AST | None,
) -> bool:
    """Return True only for ``os.open(path, flags)`` with provably read-only flags and no mode."""
    if len(node.args) != 2 or node.keywords or any(isinstance(arg, ast.Starred) for arg in node.args):
        return False
    call_dotted = _sc_dotted(node.func)
    if call_dotted is None:
        return False
    head, _, rest = call_dotted.partition(".")
    if rest == "open":
        if _sc_unshadowed_import_target(
            head, tree, aliases, params, local_assigned, frozenset({"os"}),
        ) != "os":
            return False
    elif not rest:
        if _sc_unshadowed_import_target(
            head, tree, aliases, params, local_assigned, frozenset({"os.open"}),
        ) != "os.open":
            return False
    else:
        return False

    unshadowed_getattr = (
        "getattr" not in aliases
        and "getattr" not in params
        and "getattr" not in local_assigned
        and not _sc_name_rebound_at_module_level(tree, "getattr")
    )

    def _flag_leaf(expr: ast.AST, depth: int = 0) -> tuple[bool, bool]:
        if depth > 16:
            return False, False
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            left_ok, left_rd = _flag_leaf(expr.left, depth + 1)
            right_ok, right_rd = _flag_leaf(expr.right, depth + 1)
            return (left_ok and right_ok), (left_rd or right_rd)
        if isinstance(expr, ast.Call):
            if (unshadowed_getattr and not expr.keywords and len(expr.args) == 3
                    and isinstance(expr.func, ast.Name) and expr.func.id == "getattr"
                    and isinstance(expr.args[0], ast.Name)
                    and _sc_unshadowed_import_target(
                        expr.args[0].id, tree, aliases, params, local_assigned, frozenset({"os"}),
                    ) == "os"
                    and isinstance(expr.args[1], ast.Constant)
                    and type(expr.args[1].value) is str
                    and expr.args[1].value in _SYMBOL_CLOSURE_READONLY_OS_OPEN_FLAGS
                    and isinstance(expr.args[2], ast.Constant)
                    and type(expr.args[2].value) is int
                    and expr.args[2].value == 0):
                return True, expr.args[1].value == "O_RDONLY"
            return False, False
        dotted = _sc_dotted(expr)
        if dotted is None:
            return False, False
        flag_head, _, flag_rest = dotted.partition(".")
        if flag_rest in _SYMBOL_CLOSURE_READONLY_OS_OPEN_FLAGS:
            if _sc_unshadowed_import_target(
                flag_head, tree, aliases, params, local_assigned, frozenset({"os"}),
            ) == "os":
                return True, flag_rest == "O_RDONLY"
            return False, False
        if not flag_rest:
            allowed = frozenset("os." + flag for flag in _SYMBOL_CLOSURE_READONLY_OS_OPEN_FLAGS)
            resolved = _sc_unshadowed_import_target(
                flag_head, tree, aliases, params, local_assigned, allowed,
            )
            if resolved is not None:
                return True, resolved == "os.O_RDONLY"
        return False, False

    flags_expr: ast.AST = node.args[1]
    if isinstance(flags_expr, ast.Name):
        ok_direct, rd_direct = _flag_leaf(flags_expr)
        if ok_direct and rd_direct:
            return True
        if not in_function or not isinstance(root_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        fname = flags_expr.id
        if fname in params or fname in aliases:
            return False
        store_count = 0
        delete_count = 0
        for sub in ast.walk(root_node):
            if isinstance(sub, ast.Name) and sub.id == fname:
                if isinstance(sub.ctx, ast.Store):
                    store_count += 1
                elif isinstance(sub.ctx, ast.Del):
                    delete_count += 1
            elif isinstance(sub, ast.ExceptHandler) and sub.name == fname:
                store_count += 1
            elif isinstance(sub, (ast.Import, ast.ImportFrom)):
                for imp_alias in sub.names:
                    if (imp_alias.asname or imp_alias.name.split(".")[0]) == fname:
                        store_count += 1
            elif (isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    and sub is not root_node and sub.name == fname):
                store_count += 1
        if store_count != 1 or delete_count != 0:
            return False
        assigned_rhs: ast.AST | None = None
        for stmt in root_node.body:
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name) and stmt.targets[0].id == fname
                    and stmt.lineno < node.lineno):
                assigned_rhs = stmt.value
                break
            if (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
                    and stmt.target.id == fname and stmt.value is not None
                    and stmt.lineno < node.lineno):
                assigned_rhs = stmt.value
                break
        if assigned_rhs is None:
            return False
        flags_expr = assigned_rhs

    ok_flags, has_rdonly = _flag_leaf(flags_expr)
    return ok_flags and has_rdonly


def _sc_is_stdlib_stream_print_call(
    node: ast.Call,
    tree: ast.Module,
    aliases: dict[str, str],
    params: set[str],
    local_assigned: set[str],
) -> bool:
    """Return True only for unshadowed ``print(..., file=sys.stderr|sys.stdout)``."""
    if not (isinstance(node.func, ast.Name) and node.func.id == "print"):
        return False
    if ("print" in aliases or "print" in params or "print" in local_assigned
            or _sc_name_rebound_at_module_level(tree, "print")):
        return False
    if any(kw.arg is None for kw in node.keywords):
        return False
    file_kws = [kw.value for kw in node.keywords if kw.arg == "file"]
    if len(file_kws) != 1:
        return False
    for sub in ast.walk(tree):
        if (isinstance(sub, ast.Attribute) and isinstance(sub.ctx, (ast.Store, ast.Del))
                and sub.attr in {"stderr", "stdout"}
                and isinstance(sub.value, ast.Name)
                and aliases.get(sub.value.id) == "sys"):
            return False
    dotted = _sc_dotted(file_kws[0])
    if dotted is None:
        return False
    head, _, rest = dotted.partition(".")
    if rest in {"stderr", "stdout"}:
        return _sc_unshadowed_import_target(
            head, tree, aliases, params, local_assigned, frozenset({"sys"}),
        ) == "sys"
    if not rest:
        return _sc_unshadowed_import_target(
            head, tree, aliases, params, local_assigned, _SYMBOL_CLOSURE_STDLIB_STREAMS,
        ) in _SYMBOL_CLOSURE_STDLIB_STREAMS
    return False


def _sc_string_literal_only_boundary_reference(
    root: Path,
    sorted_paths: tuple[str, ...],
    files_map: dict[str, str],
    kind: str,
) -> bool:
    """Verify every boundary reference in owned Python files sits strictly in non-f-string literals."""
    refutation = classification.refutation
    if refutation._PINNED_CLOSURE_DIGESTS.get(kind) != refutation.closure_digest(kind):
        return False
    closure_spec = refutation._CLOSURES.get(kind)
    if closure_spec is None:
        return False
    masked_pairs: list[tuple[str, str]] = []
    for rel in sorted_paths:
        expected_digest = files_map.get(rel)
        if expected_digest is None or not rel.endswith(".py"):
            return False
        target = root.joinpath(*rel.split("/"))
        try:
            if (target.is_symlink() or not target.resolve(strict=True).is_relative_to(root)
                    or not target.is_file() or target.lstat().st_nlink != 1):
                return False
            raw = target.read_bytes()
        except OSError:
            return False
        if "sha256:" + sha256(raw).hexdigest() != expected_digest:
            return False
        try:
            text = raw.decode("utf-8", "strict")
            ast.parse(text, filename=rel)
        except (UnicodeDecodeError, SyntaxError):
            return False
        lines = text.splitlines(keepends=True)
        offsets: list[int] = []
        pos = 0
        for line in lines:
            offsets.append(pos)
            pos += len(line)
        spans: list[tuple[int, int]] = []
        try:
            for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                if tok.type != tokenize.STRING:
                    continue
                quote_idx = min(
                    (idx for idx in (tok.string.find("'"), tok.string.find('"')) if idx >= 0),
                    default=-1,
                )
                if quote_idx < 0:
                    return False
                prefix = tok.string[:quote_idx].lower()
                if "f" in prefix:
                    continue
                start_line, start_col = tok.start
                end_line, end_col = tok.end
                s_idx = offsets[start_line - 1] + start_col
                e_idx = offsets[end_line - 1] + end_col
                spans.append((s_idx, e_idx))
        except (tokenize.TokenError, IndentationError, IndexError):
            return False
        if not spans:
            masked_text = text
        else:
            out_parts: list[str] = []
            cursor = 0
            for s_idx, e_idx in spans:
                out_parts.append(text[cursor:s_idx])
                chunk = text[s_idx:e_idx]
                out_parts.append("".join("\n" if ch == "\n" else " " for ch in chunk))
                cursor = e_idx
            out_parts.append(text[cursor:])
            masked_text = "".join(out_parts)
        masked_pairs.append((rel, masked_text))
    outcome = refutation._scan_boundary_references(closure_spec, masked_pairs)
    if outcome == (refutation.CLOSURE_PASS, refutation.PASS_CODE, ""):
        return True
    return outcome[0] == refutation.UNKNOWN and outcome[1] == "DYNAMIC_FEATURE_PRESENT"


def _sc_urllib_parse_only(
        root: Path,
        closure_pairs: tuple[tuple[str, str], ...],
) -> bool:
    """Confirm every urllib import across the closed closure is strictly urllib.parse."""
    for rel, digest in closure_pairs:
        if not rel.endswith(".py"):
            return False
        target = root.joinpath(*rel.split("/"))
        try:
            raw = target.read_bytes()
        except OSError:
            return False
        if "sha256:" + sha256(raw).hexdigest() != digest:
            return False
        try:
            tree = ast.parse(raw, filename=rel)
        except SyntaxError:
            return False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "urllib" or (
                        alias.name.startswith("urllib.") and alias.name != "urllib.parse"
                    ):
                        return False
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if not node.level and (
                    mod == "urllib" or (mod.startswith("urllib.") and mod != "urllib.parse")
                ):
                    return False
    return True


def _closed_python_symbol_closure_absence(
        owner: "KindRequirements",
        row: dict[str, Any],
        kind: str,
        paths: set[str],
        context: dict[str, Any],
        verdict: Any,
) -> str | None:
    """Verify pure-Python DOES_NOT_APPLY claims via symbol-granular reachable closure."""
    if not paths or not all(path.endswith(".py") for path in paths):
        return None
    urllib_external_hit = (
        verdict.code == "EXTERNAL_EFFECT_PRESENT"
        and type(verdict.detail) is str
        and verdict.detail.endswith(" uses urllib")
        and verdict.detail[:-len(" uses urllib")] in paths
    )
    boundary_ref_hit = verdict.code == classification.refutation.REFERENCE_CODE
    expected_codes = (
        frozenset({"EXTERNAL_EFFECT_PRESENT"})
        if urllib_external_hit
        else frozenset({classification.refutation.REFERENCE_CODE})
        if boundary_ref_hit
        else frozenset({"CLOSED_EFFECT_AUDIT_NOT_CLOSED", "DYNAMIC_FEATURE_PRESENT"})
    )
    validated = _valid_owner_closure_context(
        owner, row, kind, paths, context, verdict,
        expected_codes=expected_codes,
    )
    if validated is None:
        return None
    root, receipt, _ = validated
    from verifier.runtime import package_semantic_review_records as records_review

    files_map = context["files"]
    sorted_paths = tuple(sorted(paths))
    census_digest = owner.report.get("source_census_digest")
    pkg_dir_cache = getattr(owner, "_symbol_closure_pkg_dirs", None)
    if pkg_dir_cache is None or pkg_dir_cache[0] != census_digest:
        dirs: set[str] = set()
        for rel in files_map:
            for prefix, _top_pkg in _SYMBOL_CLOSURE_PKG_ROOTS:
                if rel.startswith(prefix):
                    base_depth = len(prefix.rstrip("/").split("/")) + 1
                    parts = rel.split("/")[:-1]
                    for idx in range(base_depth, len(parts) + 1):
                        dirs.add("/".join(parts[:idx]))
                    break
        pkg_dir_cache = (census_digest, frozenset(dirs))
        owner._symbol_closure_pkg_dirs = pkg_dir_cache
    package_dirs = pkg_dir_cache[1]

    cache = getattr(owner, "_closed_python_symbol_closure_cache", None)
    if cache is None:
        cache = {}
        owner._closed_python_symbol_closure_cache = cache
    cache_key = (sorted_paths, census_digest)
    closure = cache.get(cache_key)
    if closure is None:
        closure = _sc_build_symbol_closure(root, sorted_paths, files_map, package_dirs, records_review, fail_fast=True)
        cache[cache_key] = closure
    if closure["status"] != "CLOSED":
        return None
    if kind in _SYMBOL_CLOSURE_STATE_KINDS and closure["write_sites"]:
        return None
    if kind in records_review.EXTERNAL_EFFECT_KINDS and kind in closure["vocab"]:
        return None
    closure_map = dict(closure["closure"])
    if any(rel not in closure_map for rel in sorted_paths):
        return None
    for rel, digest in closure["closure"]:
        if files_map.get(rel) != digest:
            return None
        if not _sc_verify_pinned_file(owner, root, rel, digest):
            return None
    for rel in closure["absent"]:
        if rel in files_map or root.joinpath(*rel.split("/")).exists():
            return None
    if urllib_external_hit and not _sc_urllib_parse_only(root, closure["closure"]):
        return None
    if boundary_ref_hit and not _sc_string_literal_only_boundary_reference(root, sorted_paths, files_map, kind):
        return None
    return value_digest({
        "mechanism": "closed-python-symbol-closure-v1",
        "object_id": row["object_id"],
        "kind": kind,
        "closure": [list(item) for item in closure["closure"]],
        "absent": list(closure["absent"]),
        "source_census": census_digest,
        "stock_receipt": receipt["receipt_digest"],
    })

_STATIC_DOC_HTML_RE = re.compile(
    r"(?i)<\s*(?:script|iframe|object|embed|svg|img|style|link|meta|form|input|button|a\b|div\b|span\b)"
    r"|javascript:|data\s*:|vbscript:|\bon(?:click|load|error|mouseover)\s*="
)
_STATIC_DOC_GITATTR_FORBIDDEN_RE = re.compile(
    r"(?i)(?:^|\s)(?:filter|diff|merge|textconv|working-tree-encoding)\s*=|(?:^|\s)(?:ident|export-subst)(?:\s|$)"
)
_STATIC_DOC_MANIFEST_DIRECTIVES = frozenset({
    "include", "exclude", "recursive-include", "recursive-exclude",
    "graft", "prune", "global-include", "global-exclude",
})
_STATIC_DOC_REQ_PIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9._+-]+$")
_STATIC_DOC_CFF_LINE_RE = re.compile(r"^(?:[A-Za-z0-9_-]+\s*:.*|\s*-\s+.*)$")
_STATIC_DOC_PLAIN_NAMES = frozenset({"LICENSE", "NOTICE", ".gitignore"})


def _verify_static_document_file(rel: str, raw: bytes) -> bool:
    """Verify a single non-executable static file fail closed."""
    if b"\x00" in raw:
        return False
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return False
    if text.startswith("#!"):
        return False
    for ch in text:
        code = ord(ch)
        if code < 32 and ch not in ("\n", "\r", "\t"):
            return False
    name = rel.rsplit("/", 1)[-1]
    if rel.endswith(".json"):
        try:
            strict_json_loads(text)
        except (TypeError, ValueError):
            return False
        return True
    if _STATIC_DOC_HTML_RE.search(text):
        return False
    if name in _STATIC_DOC_PLAIN_NAMES:
        return True
    if name == ".gitattributes":
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if _STATIC_DOC_GITATTR_FORBIDDEN_RE.search(stripped):
                return False
        return True
    if name == "MANIFEST.in":
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if any(ch in stripped for ch in (";", "|", "&", "`", "$", "(", ")")):
                return False
            first = stripped.split(None, 1)[0]
            if first not in _STATIC_DOC_MANIFEST_DIRECTIVES:
                return False
        return True
    if name == "CITATION.cff":
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if any(tok in stripped for tok in ("!!", " !", "&", "*", "`")):
                return False
            if not _STATIC_DOC_CFF_LINE_RE.match(line):
                return False
        return True
    if name == "requirements-experiment.txt":
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if not _STATIC_DOC_REQ_PIN_RE.match(stripped):
                return False
        return True
    if name == "selected-tools.lock":
        try:
            strict_json_loads(text)
        except (TypeError, ValueError):
            return False
        return True
    if name == "uv.lock":
        if not text.startswith("version = "):
            return False
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if any(tok in stripped for tok in ("`", "$(", "eval(", "exec(", "__import__")):
                return False
        return True
    return False


def _closed_static_document_absence(
        owner: "KindRequirements",
        row: dict[str, Any],
        kind: str,
        paths: set[str],
        context: dict[str, Any],
        verdict: Any,
) -> str | None:
    """Verify DOES_NOT_APPLY claims for vetted non-executable static documents."""
    if not paths:
        return None
    if any(path.endswith((".py", ".js", ".mjs", ".sh", ".rs", ".yml", ".yaml", ".html", ".svg", ".toml", ".cose", ".pem", ".msgpack", ".gz")) for path in paths):
        return None
    validated = _valid_owner_closure_context(
        owner, row, kind, paths, context, verdict,
        expected_codes=frozenset({"UNSUPPORTED_LANGUAGE", "CLOSED_EFFECT_AUDIT_NOT_CLOSED"}),
    )
    if validated is None:
        return None
    root, receipt, _ = validated
    observed = getattr(owner, "observed", None)
    if observed is not None:
        surfaces = set(row["surfaces"])
        if any(
            link.get("source_path") in paths or link.get("target_path") in paths
            or link.get("surface_id") in surfaces or link.get("target_surface_id") in surfaces
            for field in ("source_import_bindings", "export_bindings", "markup_code_references")
            for link in observed.get(field, ())
        ):
            return None
    files_map = context["files"]
    sorted_paths = tuple(sorted(paths))
    census_digest = owner.report.get("source_census_digest")
    cache = getattr(owner, "_closed_static_doc_cache", None)
    if cache is None:
        cache = {}
        owner._closed_static_doc_cache = cache
    cache_key = (sorted_paths, census_digest)
    verified_files = cache.get(cache_key)
    if verified_files is None:
        file_digests: dict[str, str] = {}
        ok = True
        for rel in sorted_paths:
            expected_digest = files_map.get(rel)
            if expected_digest is None:
                ok = False
                break
            target = root.joinpath(*rel.split("/"))
            try:
                if (target.is_symlink() or not target.resolve(strict=True).is_relative_to(root)
                        or not target.is_file() or target.lstat().st_nlink != 1):
                    ok = False
                    break
                raw = target.read_bytes()
            except OSError:
                ok = False
                break
            if "sha256:" + sha256(raw).hexdigest() != expected_digest:
                ok = False
                break
            if not _verify_static_document_file(rel, raw):
                ok = False
                break
            file_digests[rel] = expected_digest
        verified_files = file_digests if ok else False
        cache[cache_key] = verified_files
    if verified_files is False:
        return None
    return value_digest({
        "mechanism": "closed-static-document-absence-v1",
        "object_id": row["object_id"],
        "kind": kind,
        "files": verified_files,
        "source_census": census_digest,
        "stock_receipt": receipt["receipt_digest"],
    })

_COMPOSITE_STATIC_SUFFIXES = frozenset({".json", ".md", ".txt"})
_COMPOSITE_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*")


def _verify_composite_static_file(
    rel: str,
    raw: bytes,
    kind: str,
    records_review: Any,
) -> bool:
    """Verify a static .json/.md/.txt companion file fail closed."""
    suffix = Path(rel).suffix.lower()
    if suffix not in _COMPOSITE_STATIC_SUFFIXES:
        return False
    if b"\x00" in raw:
        return False
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return False
    if text.startswith("#!"):
        return False
    for ch in text:
        code = ord(ch)
        if code < 32 and ch not in ("\n", "\r", "\t"):
            return False
    if suffix == ".json":
        try:
            strict_json_loads(text)
        except (TypeError, ValueError):
            return False
    else:
        if _STATIC_DOC_HTML_RE.search(text):
            return False
    if kind in records_review.EXTERNAL_EFFECT_KINDS:
        for word in _COMPOSITE_WORD_RE.findall(text):
            if kind in records_review._vocabulary_kinds(word):
                return False
    return True


def _closed_composite_python_static_absence(
        owner: "KindRequirements",
        row: dict[str, Any],
        kind: str,
        paths: set[str],
        context: dict[str, Any],
        verdict: Any,
) -> str | None:
    """Verify DOES_NOT_APPLY claims for composite (.py + inert .json/.md/.txt) owners."""
    if not paths:
        return None
    py_paths = tuple(sorted(path for path in paths if path.endswith(".py")))
    doc_paths = tuple(sorted(path for path in paths if not path.endswith(".py")))
    if not py_paths or not doc_paths:
        return None
    if any(Path(path).suffix.lower() not in _COMPOSITE_STATIC_SUFFIXES for path in doc_paths):
        return None
    validated = _valid_owner_closure_context(
        owner, row, kind, paths, context, verdict,
        expected_codes=frozenset({
            "CLOSED_EFFECT_AUDIT_NOT_CLOSED",
            "DYNAMIC_FEATURE_PRESENT",
            "UNSUPPORTED_LANGUAGE",
        }),
    )
    if validated is None:
        return None
    root, receipt, _ = validated
    observed = getattr(owner, "observed", None)
    if observed is not None:
        doc_set = set(doc_paths)
        doc_surfaces = {"file:" + p for p in doc_paths}
        if any(
            link.get("source_path") in doc_set or link.get("target_path") in doc_set
            or link.get("surface_id") in doc_surfaces or link.get("target_surface_id") in doc_surfaces
            for field in ("source_import_bindings", "export_bindings", "markup_code_references")
            for link in observed.get(field, ())
        ):
            return None
    from verifier.runtime import package_semantic_review_records as records_review

    files_map = context["files"]
    census_digest = owner.report.get("source_census_digest")
    pkg_dir_cache = getattr(owner, "_symbol_closure_pkg_dirs", None)
    if pkg_dir_cache is None or pkg_dir_cache[0] != census_digest:
        dirs: set[str] = set()
        for rel in files_map:
            for prefix, _top_pkg in _SYMBOL_CLOSURE_PKG_ROOTS:
                if rel.startswith(prefix):
                    base_depth = len(prefix.rstrip("/").split("/")) + 1
                    parts = rel.split("/")[:-1]
                    for idx in range(base_depth, len(parts) + 1):
                        dirs.add("/".join(parts[:idx]))
                    break
        pkg_dir_cache = (census_digest, frozenset(dirs))
        owner._symbol_closure_pkg_dirs = pkg_dir_cache
    package_dirs = pkg_dir_cache[1]

    py_cache = getattr(owner, "_closed_python_symbol_closure_cache", None)
    if py_cache is None:
        py_cache = {}
        owner._closed_python_symbol_closure_cache = py_cache
    py_key = (py_paths, census_digest)
    closure = py_cache.get(py_key)
    if closure is None:
        closure = _sc_build_symbol_closure(root, py_paths, files_map, package_dirs, records_review, fail_fast=True)
        py_cache[py_key] = closure
    if closure["status"] != "CLOSED":
        return None
    if kind in _SYMBOL_CLOSURE_STATE_KINDS and closure["write_sites"]:
        return None
    if kind in records_review.EXTERNAL_EFFECT_KINDS and kind in closure["vocab"]:
        return None
    closure_map = dict(closure["closure"])
    if any(rel not in closure_map for rel in py_paths):
        return None
    for rel, digest in closure["closure"]:
        if files_map.get(rel) != digest:
            return None
        if not _sc_verify_pinned_file(owner, root, rel, digest):
            return None
    for rel in closure["absent"]:
        if rel in files_map or root.joinpath(*rel.split("/")).exists():
            return None

    verified_docs: dict[str, str] = {}
    static_cache = getattr(owner, "_composite_static_verified_cache", None)
    for rel in doc_paths:
        expected_digest = files_map.get(rel)
        if expected_digest is None:
            return None
        if not _sc_verify_pinned_file(owner, root, rel, expected_digest, check_nlink=True):
            return None
        static_key = (rel, expected_digest, kind)
        static_ok = static_cache.get(static_key) if static_cache is not None else None
        if static_ok is None:
            target = root.joinpath(*rel.split("/"))
            try:
                raw = target.read_bytes()
            except OSError:
                return None
            if "sha256:" + sha256(raw).hexdigest() != expected_digest:
                return None
            static_ok = bool(_verify_composite_static_file(rel, raw, kind, records_review))
            if static_cache is not None:
                static_cache[static_key] = static_ok
        if not static_ok:
            return None
        verified_docs[rel] = expected_digest

    return value_digest({
        "mechanism": "closed-composite-python-static-absence-v1",
        "object_id": row["object_id"],
        "kind": kind,
        "closure": [list(item) for item in closure["closure"]],
        "absent": list(closure["absent"]),
        "static_files": verified_docs,
        "source_census": census_digest,
        "stock_receipt": receipt["receipt_digest"],
    })




def _path_lstat_stamp(root: Path, rel: str) -> tuple[int, ...] | None:
    """Return a regular-file lstat stamp for ``rel``, or None on missing/non-regular entries."""
    target = root.joinpath(*rel.split("/"))
    try:
        info = target.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return (
        info.st_mode,
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


class KindRequirements:
    """One source snapshot and its additive requirement basis; no subject runs."""

    def __init__(self, root: Path, declaration: dict[str, Any], *,
                 _validated_representation_subjects: frozenset[str] | None = None,
                 _reason_selection: Any = None) -> None:
        self.root = root
        self._closed_surface_screen_cache: dict[tuple[str, ...], Any] = {}
        self._hardware_cli_closure_cache: dict[tuple[str, ...], Any] = {}
        self._closed_python_symbol_closure_cache: dict[tuple[Any, ...], Any] = {}
        self._verified_pinned_file_cache: dict[tuple[str, str, str, bool], tuple[int, ...]] = {}
        self._composite_static_verified_cache: dict[tuple[str, str, str], bool] = {}
        self._classified_by_kind: dict[tuple[str, int, int], dict[str, dict[str, Any]]] = {}
        self._absence_replay_cache: dict[
            tuple[str, str],
            tuple[Any, dict[str, Any], dict[str, Any] | None],
        ] = {}
        self.registry = contracts.namespace_registry(declaration["extensions"])
        self.declarations = {row["object_id"]: row for row in declaration["objects"]}
        self._runtime_marker_graph = declaration.get("consequence_graph")
        documentary_selection = (
            (declaration, _validated_representation_subjects)
            if declaration.get("schema_version") == namespace_manifest.SCHEMA
            and type(_validated_representation_subjects) is frozenset
            and all(type(identifier) is str for identifier in _validated_representation_subjects)
            else None
        )
        self._license_documentary_selection = (
            documentary_selection if {_LICENSE_DOCUMENT_OWNER, _REPOSITORY_NOTICE_OWNER} & self.declarations.keys() else None
        )
        self._citation_documentary_selection = (
            documentary_selection if _CITATION_METADATA_OWNER in self.declarations else None
        )
        self._contribution_form_selection = (
            documentary_selection if _CONTRIBUTION_FORM_OWNER in self.declarations else None
        )
        self._reviewed_artifact_role_selection = (
            documentary_selection
            if {_EXPERIMENT_ENVIRONMENT_OWNER, _RECORDED_PROOF_OWNER, _RECORDED_RESULTS_OWNER,
                _UV_LOCK_OWNER, _DISTRIBUTION_OWNER} & self.declarations.keys()
            else None
        )
        self._readme_actuator_selection = (
            documentary_selection if _README_ACTUATOR_OWNER in self.declarations else None
        )
        self.execution_mechanisms: dict[str, frozenset[str]] = {
            identifier: frozenset(
                row["mechanism"]
                for row in declaration.get("execution_checks", [])
                if row.get("object_id") == identifier
                and type(row.get("mechanism")) is str
            )
            for identifier in self.declarations
        }
        try:
            observed = discovery.discover(root)
        except ValueError as exc:
            if not str(exc).endswith(("_UNAVAILABLE", "_CAPACITY", "_CAPACITY_EXHAUSTED")):
                raise
            raise OSError("PACKAGE_KIND_REQUIREMENTS_UNAVAILABLE: " + str(exc)) from exc
        # Retain this exact in-memory discovery snapshot for package-tier source
        # adapters.  Re-running discovery per object would create thousands of
        # inconsistent coordinates and make graph cost dominate subject work.
        # ``recapture`` below still closes the snapshot against current bytes.
        self.observed = observed
        from verifier.runtime import package_original_kind_catalog_repository_assets as documentary_catalog

        archive_scope = documentary_catalog._RETAINED_FACET_SCOPE
        self._unclosed_archive_role_keys = frozenset()
        if (documentary_catalog.retained_document_policy_selected(self.declarations, archive_scope)
                and not documentary_catalog.retained_facet_runtime_scope(
                    declaration, observed, _validated_representation_subjects)):
            self._unclosed_archive_role_keys = frozenset(documentary_catalog.document_policy_role_keys(archive_scope))
        self.census = observed["census"]
        self.javascript_mechanism = observed.get("javascript_mechanism")
        self.systems_mechanism = observed.get("systems_mechanism")
        self.markup_binding = discovery.namespace_html.binding(observed)
        self.workflow_binding = observed.get("workflow_binding", discovery.namespace_workflows.EMPTY)
        consequential = consequences.assess_consequences(declaration["objects"], self.registry,
            observed, declaration.get("consequence_graph"))
        # The same fresh closure context as admission: a package path cannot establish
        # a DOES_NOT_APPLY that admission would refuse, and vice versa.
        refutation_context = classification.refutation_context(
            observed, value_digest(namespace_admission.mechanism_binding()), root=root)
        self._current_refutation_context = refutation_context
        self._discovered_surface_paths = {
            row["surface_id"]: row["path"] for row in observed["surfaces"]
        }
        documented_answers: tuple[dict[str, str], ...] = ()
        reason_selection = None
        self._citation_bench_reason_seal = None
        if (root / "reasons.vstd").is_file():
            from verifier.runtime.tier_zero_reasoning import integration as reason_integration

            reason_selection = (
                _reason_selection
                if _reason_selection is not None
                else reason_integration.select_root_reasons(root)
            )
            citation_row = self.declarations.get(_CITATION_METADATA_OWNER)
            if citation_row is not None and citation_row["classification"].get("BENCH", {}).get("status") == "DOES_NOT_APPLY":
                self._citation_bench_reason_seal = _citation_bench_reason_seal(reason_selection, citation_row)
            documented_answers = reason_integration.documented_applicability_answers(
                reason_selection, declaration["objects"]
            )
        # A compiled denial alone cannot transfer the independent Pages
        # reader authority into this assessment.
        self._verified_crosswalk_scope = None
        crosswalk_row = self.declarations.get(_CROSSWALK_DOCUMENTARY_OWNER, {})
        crosswalk_cells = crosswalk_row.get("classification", {})
        if any(isinstance(cell := crosswalk_cells.get(kind), dict) and cell.get("status") == "DOES_NOT_APPLY"
               for kind in _CROSSWALK_DOCUMENTARY_KINDS):
            if (reason_selection is not None and documentary_selection is not None
                    and _CROSSWALK_DOCUMENTARY_OWNER not in documentary_selection[1]):
                try:
                    scope = documentary_catalog._CROSSWALK_PAGES_SCOPE
                    keys = frozenset((_CROSSWALK_DOCUMENTARY_OWNER, kind) for kind in _CROSSWALK_DOCUMENTARY_KINDS)
                    if (frozenset(documentary_catalog.document_policy_role_keys(scope)) == keys
                            and documentary_catalog.retained_document_policy_selected(self.declarations, scope)):
                        answers = documentary_catalog.compile_document_policy_denials(
                            root, self.declarations, refutation_context["files"], declaration.get("consequence_graph"),
                            reason_selection, scope=scope, selection_namespace=documentary_selection[0],
                        )
                        expected = {kind: crosswalk_cells.get(kind) for kind in _CROSSWALK_DOCUMENTARY_KINDS}
                        if answers == {_CROSSWALK_DOCUMENTARY_OWNER: expected}:
                            self._verified_crosswalk_scope = (
                                documentary_catalog.document_policy_cohort_seal(scope),
                                value_digest(crosswalk_row),
                                value_digest(declaration.get("consequence_graph")),
                                self.census["census_digest"],
                                reason_selection.authority.get("sha256"),
                            )
                except (AttributeError, OSError, ValueError):
                    pass
        self._static_link_verification_cache: dict[Any, Any] = {}
        self._absence_compiler_cache: dict[tuple[Any, ...], Any] = {}
        self._static_link_owner_roles, self._verified_static_link_scopes = _collect_static_link_scopes(
            root, self.declarations, declaration.get("consequence_graph"),
            refutation_context["files"], reason_selection, documentary_selection,
            documentary_catalog, self.census["census_digest"],
            verified_cache=self._static_link_verification_cache,
        )
        exact_bindings, source_denials = namespace_admission._checked_documentary_required_projection(
            declaration, _validated_representation_subjects if documentary_selection is not None else None,
            reason_selection, observed, refutation_context, consequential,
        )
        classified = classification.assess_classification(declaration["objects"], self.registry,
            observed, consequence_kinds=consequential["required_kinds"],
            refutation_context=refutation_context,
            documented_applicability_answers=documented_answers,
            exact_required_bindings=exact_bindings, documentary_source_denials=source_denials)
        self.harness_applicability = package_harness_applicability.assess_selected_repository(
            root, declaration, classified["objects"])
        self.objects = {row["object_id"]: row for row in classified["objects"]}
        findings = consequential["findings"] + classified["findings"]
        status = ("FAIL" if any(row["status"] == "FAIL" for row in findings)
                  else "UNKNOWN" if findings or observed["gaps"] else "PASS")
        if self.harness_applicability["selection_status"] == "SELECTED":
            if self.harness_applicability["status"] == "FAIL":
                status = "FAIL"
            elif self.harness_applicability["status"] != "PASS" and status == "PASS":
                status = "UNKNOWN"
        self.report = {"status": status, "discovery_status": "PASS",
            "export_binding_digest": value_digest(observed.get("export_bindings", [])),
            "javascript_mechanism": self.javascript_mechanism,
            "systems_mechanism": self.systems_mechanism,
            "markup_binding": self.markup_binding,
            "workflow_binding": self.workflow_binding,
            "source_census_digest": self.census["census_digest"],
            "discovery_gaps": observed["gaps"], "findings": findings, "objects": classified["objects"],
            "harness_applicability": self.harness_applicability,
            "consequence_graph": consequential,
            "claim_boundary": "Derived obligation selection only; no typed-record conversion, domain applicability proof, execution or confinement claim."}

    def kinds(self, object_id: str) -> set[str]:
        """Return the full effective set, including unrefuted conditional hints."""
        return set(self.objects[object_id]["effective_kinds"])

    def basis(self, object_id: str, kind: str) -> dict[str, Any]:
        row = self.objects[object_id]
        return {"kind": kind, "declared": kind in row["declared_kinds"],
            "necessity": "NECESSARY" if kind in row["necessary_kinds"] else "CONDITIONAL_UNRESOLVED",
            "reasons": row["kind_reasons"][kind],
            "source_census_digest": self.report["source_census_digest"]}

    def unreviewed_source_kind_absence(self, object_id: str, kind: str) -> dict[str, Any] | None:
        """Replay the owned-source refutation for a role that has no reviewed answer yet.

        Agent-added (Claude, 2026-12-25), not yet read by Tyler.  Only a manifest
        answer that is still UNRESOLVED qualifies.  The candidate answer binds every
        owned file at its current census digest; it is checked by exactly the replay
        that ``documented_source_kind_absence`` applies to a reviewed DOES_NOT_APPLY,
        and it is never written to the manifest or the reasons ledger.
        """
        row = self.declarations.get(object_id)
        if row is None or type(row.get("classification")) is not dict:
            return None
        decision = row["classification"].get(kind)
        if decision is not None and (type(decision) is not dict or decision.get("status") != "UNRESOLVED"):
            return None
        context = getattr(self, "_current_refutation_context", None)
        if context is None:
            return None
        paths = sorted({
            self._discovered_surface_paths[surface] for surface in row["surfaces"]
            if surface in self._discovered_surface_paths
        })
        if not paths or any(path not in context["files"] for path in paths):
            return None
        candidate = {
            "status": "DOES_NOT_APPLY",
            "reason": "No reviewed answer; the installed owned-source refutation is replayed on the current bytes.",
            "evidence": [{"path": path, "sha256": context["files"][path]} for path in paths],
        }
        had = kind in row["classification"]
        row["classification"][kind] = candidate
        try:
            return self.documented_source_kind_absence(object_id, kind)
        finally:
            if had:
                row["classification"][kind] = decision
            else:
                del row["classification"][kind]

    def documented_source_kind_absence(self, object_id: str, kind: str) -> dict[str, Any] | None:
        """Replay the owned-source refutation without changing selected obligations."""
        if (object_id, kind) in getattr(self, "_unclosed_archive_role_keys", ()):
            return None
        crosswalk_role = object_id == _CROSSWALK_DOCUMENTARY_OWNER and kind in _CROSSWALK_DOCUMENTARY_KINDS
        if crosswalk_role and getattr(self, "_verified_crosswalk_scope", None) is None:
            return None
        static_scope = getattr(self, "_static_link_owner_roles", {}).get((object_id, kind))
        if static_scope is not None:
            if getattr(self, "_verified_static_link_scopes", {}).get(static_scope) is None:
                return None
            from verifier.runtime import package_original_kind_catalog_repository_assets as _doc_cat
            static_ctx = getattr(self, "_current_refutation_context", None)
            decl_lc = getattr(_doc_cat, "_DOCUMENT_POLICY_DECLARATIVE_SCOPES", {}).get(static_scope, {}).get("link_check")
            verify_dispatch = getattr(_doc_cat, "_verify_declarative_link_check", None)
            if (static_ctx is None or not (
                    verify_dispatch(
                        decl_lc, self.root, static_ctx["files"],
                        _doc_cat._document_policy_record(static_scope),
                        verified_cache=getattr(self, "_static_link_verification_cache", None),
                    ) if callable(verify_dispatch) else _doc_cat._verify_static_link_scope(
                        self.root, static_ctx["files"], _doc_cat._document_policy_record(static_scope),
                        verified_cache=getattr(self, "_static_link_verification_cache", None),
                    ))):
                return None
        row = self.declarations[object_id]
        classified = self.objects[object_id]
        adopted = set(classified["declared_kinds"])
        consequence = self.report["consequence_graph"]
        consequential = consequence["required_kinds"].get(object_id, [])
        if object_id == _RUNTIME_DOCUMENTARY_MARKER and kind not in {"ACTUATOR", "MARKET"}:
            graph = self._runtime_marker_graph
            if (graph is None or consequence["graph_digest"] != value_digest(graph)
                    or consequence["reachable_effects"].get(object_id)
                    or any(object_id in (edge["source"], edge["target"]) for edge in graph["edges"])
                    or any(effect["object_id"] == object_id for effect in graph["effects"])):
                return None
        decision = row.get("classification", {}).get(kind)
        if (kind in adopted or kind in consequential or type(decision) is not dict
                or decision.get("status") != "DOES_NOT_APPLY"):
            return None
        classified_rows = classified["classification"]
        classified_cache = getattr(self, "_classified_by_kind", None)
        if classified_cache is not None:
            cache_key = (object_id, id(classified_rows), len(classified_rows))
            by_kind = classified_cache.get(cache_key)
            if by_kind is None:
                by_kind = {}
                for value in classified_rows:
                    by_kind.setdefault(value["kind"], value)
                classified_cache[cache_key] = by_kind
            source_decision = by_kind.get(kind)
        else:
            source_decision = next(
                (value for value in classified_rows if value["kind"] == kind),
                None,
            )
        if source_decision is None or source_decision.get("source_declared") is not False:
            return None
        paths = {
            self._discovered_surface_paths[surface] for surface in row["surfaces"]
            if surface in self._discovered_surface_paths
        }
        context = self._current_refutation_context
        support, _ = classification.binding_status(decision, context["files"], paths)
        if support != "PASS":
            return None
        replay_cache = getattr(self, "_absence_replay_cache", None)
        root = getattr(self, "root", None)
        snapshot_key: tuple[Any, ...] | None = None
        if (replay_cache is not None and not crosswalk_role and static_scope is None
                and isinstance(root, Path) and paths):
            sorted_paths = tuple(sorted(paths))
            stamps = tuple(_path_lstat_stamp(root, path) for path in sorted_paths)
            if all(stamp is not None for stamp in stamps):
                snapshot_key = (
                    tuple(row["surfaces"]),
                    id(context),
                    id(self._discovered_surface_paths),
                    len(self._discovered_surface_paths),
                    sorted_paths,
                    tuple(context["files"].get(path) for path in sorted_paths),
                    stamps,
                    self.report["source_census_digest"],
                    tuple(sorted(adopted)),
                    tuple(consequential),
                )
                cached = replay_cache.get((object_id, kind))
                if cached is not None and cached[0] == snapshot_key and cached[1] == decision:
                    return None if cached[2] is None else dict(cached[2])
        verdict = classification._non_applicability_verdict(
            object_id, kind, decision, paths, context,
        )
        if ((object_id, kind) != _CITATION_BENCH_OWNER_KIND
                and verdict.status == classification.DOCUMENTED and verdict.code == classification.DOCUMENTED_CODE
                and verdict.receipt is not None):
            receipt_digest = verdict.receipt["receipt_digest"]
        else:
            receipt_digest = _documentary_package_marker_source_absence(row, kind, paths, context, verdict)
            if receipt_digest is None and object_id == _REPO_FILE_POLICY_OWNER:
                receipt_digest = _registered_repository_file_policy_absence(
                    row, kind, paths, context, verdict, self.observed,
                )
            if receipt_digest is None and object_id == _REPOSITORY_NOTICE_OWNER:
                licensed = self._license_documentary_selection
                if licensed is not None:
                    declaration, represented_subjects = licensed
                    receipt_digest = _registered_repository_notice_absence(
                        row, kind, paths, context, verdict, self.observed, declaration, represented_subjects,
                        self.report["consequence_graph"], self.report["source_census_digest"],
                    )
            if receipt_digest is None and object_id == _LICENSE_DOCUMENT_OWNER:
                licensed = self._license_documentary_selection
                if licensed is not None:
                    declaration, represented_subjects = licensed
                    receipt_digest = _registered_license_text_absence(
                        row, kind, paths, context, verdict, self.observed,
                        declaration, represented_subjects, self.report["consequence_graph"],
                    )
            if receipt_digest is None and object_id == _CITATION_METADATA_OWNER:
                citation = self._citation_documentary_selection
                if citation is not None:
                    declaration, represented_subjects = citation
                    receipt_digest = _registered_citation_metadata_absence(
                        row, kind, paths, context, verdict, self.observed,
                        declaration, represented_subjects, self.report["consequence_graph"],
                        bench_reason_seal=self._citation_bench_reason_seal,
                        source_census_digest=self.report["source_census_digest"],
                    )
            if receipt_digest is None and object_id == _CONTRIBUTION_FORM_OWNER:
                form = self._contribution_form_selection
                if form is not None:
                    declaration, represented_subjects = form
                    receipt_digest = _registered_contribution_form_absence(
                        row, kind, paths, context, verdict, self.observed,
                        declaration, represented_subjects, self.report["consequence_graph"],
                    )
            if receipt_digest is None and object_id in {_EXPERIMENT_ENVIRONMENT_OWNER, _RECORDED_PROOF_OWNER}:
                selection = self._reviewed_artifact_role_selection
                if selection is not None:
                    declaration, represented_subjects = selection
                    review = (_registered_experiment_environment_absence if object_id == _EXPERIMENT_ENVIRONMENT_OWNER
                              else _registered_recorded_proof_role_absence)
                    receipt_digest = review(
                        row, kind, paths, context, verdict, self.observed, declaration, represented_subjects,
                        consequence, self.report["source_census_digest"],
                    )
            if receipt_digest is None and object_id == _UV_LOCK_OWNER:
                selection = self._reviewed_artifact_role_selection
                if selection is not None:
                    declaration, represented_subjects = selection
                    receipt_digest = _registered_uv_lock_absence(
                        row, kind, paths, context, verdict, self.observed, declaration, represented_subjects,
                        consequence, self.report["source_census_digest"], self.registry,
                        compiled_cache=getattr(self, "_absence_compiler_cache", None),
                    )
            if receipt_digest is None and object_id == _RECORDED_RESULTS_OWNER:
                receipt_digest = _registered_recorded_results_absence(self, row, kind, paths, context, verdict)
            if receipt_digest is None and object_id == _DISTRIBUTION_OWNER:
                selection = self._reviewed_artifact_role_selection
                if selection is not None:
                    declaration, represented_subjects = selection
                    receipt_digest = _registered_distribution_metadata_absence(
                        row, kind, paths, context, verdict, self.observed, declaration, represented_subjects,
                        consequence, self.report["source_census_digest"], self.registry,
                        compiled_cache=getattr(self, "_absence_compiler_cache", None),
                    )
            if receipt_digest is None and object_id == _README_ACTUATOR_OWNER and kind == "ACTUATOR":
                readme = self._readme_actuator_selection
                if readme is not None:
                    declaration, represented_subjects = readme
                    receipt_digest = _registered_readme_actuator_absence(
                        row, kind, paths, context, verdict, self.observed,
                        declaration, represented_subjects, self.report["consequence_graph"],
                        self.report["source_census_digest"],
                    )
            if receipt_digest is None:
                receipt_digest = _registered_static_actuator_boundary_absence(
                    self, row, kind, paths, context, verdict,
                )
            if receipt_digest is None:
                receipt_digest = _closed_python_screen_absence(
                    self, row, kind, paths, context, verdict,
                )
            if receipt_digest is None:
                receipt_digest = _hardware_cli_closure_absence(
                    self, row, kind, paths, context, verdict,
                )
            if receipt_digest is None:
                receipt_digest = _closed_python_symbol_closure_absence(
                    self, row, kind, paths, context, verdict,
                )
            if receipt_digest is None:
                receipt_digest = _closed_static_document_absence(
                    self, row, kind, paths, context, verdict,
                )
            if receipt_digest is None:
                receipt_digest = _closed_composite_python_static_absence(
                    self, row, kind, paths, context, verdict,
                )
            if receipt_digest is None:
                if snapshot_key is not None and replay_cache is not None:
                    replay_cache[(object_id, kind)] = (snapshot_key, deepcopy(decision), None)
                return None
        if crosswalk_role:
            from verifier.runtime import package_original_kind_catalog_repository_assets as documentary_catalog

            try:
                scope = documentary_catalog._CROSSWALK_PAGES_SCOPE
                if self._verified_crosswalk_scope != (
                    documentary_catalog.document_policy_cohort_seal(scope),
                    value_digest(row),
                    value_digest(self._runtime_marker_graph),
                    self.census["census_digest"],
                    context["files"].get("reasons.vstd"),
                ):
                    return None
                record = documentary_catalog._document_policy_record(scope)
                if (not all(context["files"].get(path) == current
                            and documentary_catalog._document_policy_bytes_digest(self.root, path) == current
                            for path, current in record["pins"].items())
                        or not documentary_catalog._crosswalk_pages_reader_scope(self.root, context["files"], record)):
                    return None
            except (AttributeError, OSError, ValueError):
                return None
        result = {
            "kind": kind,
            "status": classification.DOCUMENTED,
            "refutation_receipt_digest": receipt_digest,
            "source_census_digest": self.report["source_census_digest"],
        }
        if snapshot_key is not None and replay_cache is not None:
            replay_cache[(object_id, kind)] = (snapshot_key, deepcopy(decision), dict(result))
        return result

    def refinements(self, tier: int) -> list[dict[str, Any]]:
        """Missing specialized contracts stay separate from registered instances."""
        return [{"object_id": identifier, "kind": kind, "through_tier": tier, "status": "UNKNOWN",
                 "reason": self.registry[kind].reason,
                 "blocker": "PACKAGE_REFINEMENT_HIGHER_TIER_CONTRACT_NOT_ESTABLISHED",
                 "base_obligations_inherited": True, "kind_requirement": self.basis(identifier, kind)}
                for identifier in self.objects for kind in sorted(self.kinds(identifier))
                if self.registry[kind].extends is not None]

    def recapture(self) -> None:
        """Retain the exact discovery snapshot through package or focused replay."""
        discovery.namespace_javascript.recapture(self.javascript_mechanism)
        discovery.namespace_systems.recapture(self.systems_mechanism)
        discovery.namespace_html.recapture(self.markup_binding["mechanism"])
        discovery.namespace_svg.recapture(self.markup_binding["svg_mechanism"])
        discovery.namespace_workflows.recapture(self.workflow_binding)
        if discovery.capture_candidate_source_census(
                self.root, allow_untracked_only=True) != self.census:
            raise ValueError("PACKAGE_KIND_SOURCE_CHANGED")
