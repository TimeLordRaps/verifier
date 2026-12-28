"""Migrate Verifier's root declaration without inventing applicability evidence.

Terminology: YAML Ain't Markup Language (YAML).

Terminology: abstract syntax tree (AST); identifier (ID); Secure Hash Algorithm
256-bit (SHA-256).

This installed engine is specific to Verifier's own repository, not a generic
semantic classifier. Its maintainer command previews by default; the separate
package-manifest refresh transaction lets default root numeric polish replay only
already selected policies. Publication requires an external, exclusive backup
and refuses concurrently changed bytes.
Existing namespace decisions remain explicit, including UNKNOWN outcomes.
JavaScript Object Notation (JSON); command-line interface (CLI);
application programming interface (API); central processing unit (CPU);
operating system (OS).
"""

from __future__ import annotations

from verifier.runtime import package_source_profile_carry as pending_carry

import argparse
import ast
from concurrent.futures import ProcessPoolExecutor
from copy import deepcopy
import json
import multiprocessing
import os
import re
from pathlib import Path
import tempfile
from typing import Any

from verifier.core.namespace import NamespaceObject
from verifier.domains.contracts import current_object_routes
from verifier.runtime import (
    namespace_consequences,
    namespace_discovery,
    namespace_contracts,
    namespace_manifest,
    package_harness_applicability,
    package_graph_representation,
)
from verifier.runtime import (
    package_manifest,
    package_namespace_review,
    package_original_kind_catalog,
    package_original_review_computation,
    package_original_review_people,
    package_original_review_systems,
    package_review_stage_gaps,
    package_semantic_review_admission,
    package_semantic_review_commands,
    package_semantic_review_core,
    package_semantic_review_hardware_cli,
    package_semantic_review_operations,
    package_semantic_review_package_object,
    package_semantic_review_partitions,
    package_semantic_review_polish,
    package_semantic_review_records,
    package_semantic_review_scripts,
    package_semantic_review_self_polish,
    package_semantic_review_subjects,
    package_semantic_review_verifier,
    package_semantic_ownership,
    self_polish_estate,
    tier_zero_manifest,
    tier_zero_profile,
)
from verifier.runtime.package_instance_evidence import (
    STRUCTURAL,
    canonical_source_semantic_path,
    _source_semantic_profile as _validated_source_semantic_profile,
)
from verifier.runtime.self_polish_estate import bytes_digest
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest


_COMPACT_TRANSPORT_PREFERRED_BYTES = 8 * 1024 * 1024


_PACKAGE_REVIEW_MODULES = (
    package_namespace_review,
    package_semantic_review_records,
    package_semantic_review_operations,
    package_semantic_review_subjects,
    package_semantic_review_verifier,
    package_semantic_review_scripts,
    package_semantic_review_admission,
    package_semantic_review_commands,
    package_semantic_review_hardware_cli,
    package_semantic_review_partitions,
    package_semantic_review_polish,
    package_semantic_review_self_polish,
    package_original_review_people,
    package_original_review_systems,
    package_original_review_computation,
    package_semantic_review_core,
    package_semantic_review_package_object,
)


# Each review family owns its exact feature-near obligation rationale.  The
# public review document deliberately exposes the classification rationale and
# declaration values separately; this table binds the small, source-owned
# sentence used when those two pieces become one manifest obligation binding.
_PACKAGE_REVIEW_OBLIGATION_SUFFIXES = {
    package_namespace_review: (
        " This Tier-0 declaration names the boundary only; mechanism execution "
        "and higher-tier semantic fulfillment remain unestablished."
    ),
    package_semantic_review_records: (
        " This source-bound Tier-0 declaration states the boundary; mechanism "
        "truth and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_operations: (
        " This Tier-0 declaration names the reviewed boundary only; mechanism "
        "execution and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_subjects: (
        " This Tier-0 declaration names the reviewed boundary only; mechanism "
        "execution and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_verifier: (
        " This Tier-0 declaration names the reviewed boundary only; mechanism "
        "execution and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_scripts: (
        " This Tier-0 declaration names the reviewed boundary only; execution "
        "and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_admission: (
        " This Tier-0 declaration names the exact reviewed boundary only; "
        "mechanism execution and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_commands: (
        " This Tier-0 declaration names the reviewed boundary only; mechanism "
        "execution and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_hardware_cli: (
        " This Tier-0 declaration names only the exact reviewed source boundary; "
        "execution and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_partitions: (
        " This Tier-0 declaration names the reviewed exact-source boundary only; "
        "mechanism execution, semantic truth, and Tier-1-plus fulfillment remain "
        "unestablished."
    ),
    package_semantic_review_polish: (
        " This Tier-0 declaration names the reviewed boundary only; mechanism "
        "execution and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_self_polish: (
        " This Tier-0 declaration names the reviewed boundary only; mechanism "
        "execution and Tier-1-plus fulfillment remain unestablished."
    ),
    package_original_review_people: (
        " This exact-source Tier-0 declaration states the boundary; mechanism "
        "truth and Tier-1-plus fulfillment remain unestablished."
    ),
    package_original_review_systems: (
        " This declaration records the reviewed Tier-0 boundary only; mechanism "
        "execution and Tier-1-plus fulfillment remain unestablished."
    ),
    package_original_review_computation: (
        " This exact-source Tier-0 declaration states the boundary; mechanism "
        "truth and Tier-1-plus fulfillment remain unestablished."
    ),
    package_semantic_review_core: (
        " This Tier-0 declaration names the exact reviewed source boundary only; "
        "mechanism execution, declaration truth, and Tier-1-plus fulfillment "
        "remain unestablished."
    ),
    package_semantic_review_package_object: (
        " This Tier-0 declaration names the exact reviewed source boundary only; "
        "execution, declaration truth, generated-byte freshness and Tier-1-plus "
        "fulfillment remain unestablished."
    ),
}


# The installed root immediately predates these exact catalog additions.  This
# is a finite predecessor, not a rule that permits arbitrary missing surfaces.
_PRE_APPLICABILITY_MISSING_OWNED_PATHS = {
    "vstd-package-graph-contract": frozenset(
        {"src/verifier/runtime/package_contract_profiles.py"}
    ),
    "vstd-package-worker-exchange": frozenset(
        {
            "src/verifier/runtime/emulator_control_execution.py",
            "src/verifier/runtime/emulator_control_worker.py",
            "src/verifier/runtime/token_asset_execution.py",
            "src/verifier/runtime/token_asset_worker.py",
        }
    ),
    "vstd-repository-admission-assets": frozenset(
        {"src/verifier/schemas/verifier-package-contract-coverage-2.schema.json"}
    ),
    "vstd-test-namespace-admission-regressions": frozenset(
        {
            "tests/test_applicability_declaration_contract.py",
            "tests/test_package_contract_profiles.py",
            "tests/test_package_manifest_migration_added_execution.py",
            "tests/test_package_semantic_ownership_added_kind_behavioral.py",
            "tests/test_polish0_interface_adversary.py",
        }
    ),
    "vstd-test-polish-regressions": frozenset(
        {
            "tests/test_package_polish_coordinate_commitments.py",
            "tests/test_package_polish_refresh_binding.py",
        }
    ),
    "vstd-test-runtime-execution-regressions": frozenset(
        {
            "tests/test_added_kind_behavioral_mechanisms.py",
            "tests/test_added_kind_instance_evidence.py",
            "tests/test_added_kind_package_route_integration.py",
            "tests/test_package_asset_execution.py",
            "tests/test_package_emulator_control_execution.py",
            "tests/test_package_subject_binding.py",
        }
    ),
}

_PRE_APPLICABILITY_REPRESENTATION_ROLES = {
    "vstd-accelerator-profile-reader": (
        "Read-only projection of installed declared accelerator profiles."
    ),
    "vstd-accelerator-profile-registry": (
        "Finite accelerator profile catalog and lookup representation."
    ),
    "vstd-accessibility-artifact-reader": (
        "Selected accessibility-artifact acquisition and diagnostic explanation "
        "projection."
    ),
    "vstd-added-kind-behavioral-verifier": (
        "Pure source-bound MARKET, ROBOT and FINBOT retained-evidence certificate "
        "construction and independent replay."
    ),
    "vstd-javascript-parser-protocol": (
        "Parent/isolated-worker JavaScript syntax-census request and response "
        "protocol."
    ),
    "vstd-object-obligation-inventory": (
        "Current object-obligation inventory and registration denominator."
    ),
    "vstd-package-manifest-migration-controller": (
        "Verifier-repository-specific manifest preview, semantic-ownership "
        "migration, review retention, and guarded atomic replacement."
    ),
    "vstd-polish-findings-projection": (
        "Diagnostic report acquisition and deterministic retained-finding "
        "comparison."
    ),
    "vstd-systems-parser-protocol": (
        "Parent/isolated-worker Rust and Bash syntax-census request and response "
        "protocol."
    ),
    "vstd-vgsat-native-verifier-adapters": (
        "Exact vendored AlgoTune predicates, import shim, candidate invocation "
        "and bounded observation wrapper."
    ),
    "vstd-vgsat-public-result-records": (
        "Retained public audit, baseline report and fail-closed live-runtime "
        "blocker record."
    ),
    "vstd-workflow-parser-protocol": (
        "Parent/isolated-worker YAML workflow census, reference resolution and "
        "command declaration protocol."
    ),
}


def _is_exact_reviewed_representation_role_transition(
    object_id: str, prior: Any, current: Any
) -> bool:
    """Recognize one closed predecessor-to-current catalog payload transition."""

    prior_role = _PRE_APPLICABILITY_REPRESENTATION_ROLES.get(object_id)
    if prior_role is None:
        return False
    current_roles = [
        spec.representation_role
        for spec in package_semantic_ownership.SEMANTIC_OWNERSHIP_SPECS
        if spec.object_id == object_id
    ]
    return (
        len(current_roles) == 1
        and prior_role != current_roles[0]
        and prior == {"representation_role": prior_role}
        and current == {"representation_role": current_roles[0]}
    )

# One reviewed named object predates its current three-file source grouping.
# This is a finite lifecycle edge, not a generic invitation to retain stale
# payloads: both old fields and the explicit review selection must match.
_PRE_APPLICABILITY_NAMED_METADATA_TRANSITIONS = {
    "vstd-manifest-write": {
        "payload": {
            "representation_role": "src/verifier/runtime/namespace_cli.py"
        },
        "reason": (
            "The implementation at src/verifier/runtime/namespace_cli.py has an "
            "explicit TRANSACTION boundary."
        ),
    }
}


def _select_named_metadata_transition(
    object_id: str,
    row: dict,
    *,
    current_payload: dict,
    current_reason: str,
    refresh_reviewed: bool,
    select_package_namespace_review: bool,
) -> bool:
    """Recognize one exact selected predecessor; reject every near miss."""

    payload = row.get("payload")
    reason = row.get("reason")
    if payload == current_payload:
        if reason != current_reason:
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_OBJECT_REASON_DIFFERS:" + object_id
            )
        return False
    transition = _PRE_APPLICABILITY_NAMED_METADATA_TRANSITIONS.get(object_id)
    if transition is None or payload != transition["payload"]:
        raise ValueError(
            "PACKAGE_MIGRATION_PREDECESSOR_PAYLOAD_DIFFERS:" + object_id
        )
    if reason != transition["reason"]:
        raise ValueError(
            "PACKAGE_MIGRATION_PREDECESSOR_OBJECT_REASON_DIFFERS:" + object_id
        )
    if not (refresh_reviewed and select_package_namespace_review):
        raise ValueError(
            "PACKAGE_MIGRATION_PREDECESSOR_PAYLOAD_DIFFERS:" + object_id
        )
    return True

# These hashes bind status, rationale, declaration text, and evidence paths but
# intentionally exclude evidence SHA-256 values.  The explicit reviewed refresh
# may rebind SHA values only after this exact predecessor projection is proven.
_PRE_APPLICABILITY_CLASSIFICATION_PROJECTIONS = {
    "vstd-package-graph-contract": "sha256:384102ecc9c30f18c95fb0e4aae15696840de718a38c37b5e28fb08415d85345",
    "vstd-package-worker-exchange": "sha256:46e5db24cd3777c053ce7b59296c1d990273ab8c93ea644814071b7513ebd949",
    "vstd-repository-admission-assets": "sha256:59c258808bc0e471f3808887145ac100a35014414de26aae3c1cbe5275290c5e",
    "vstd-test-namespace-admission-regressions": "sha256:f513e8794caba2efb41bc077d7481f9bdc9df67c78d75607310464c668f48883",
    "vstd-test-polish-regressions": "sha256:53ff3b9408a881212384943c9c756745be69073dbc5eacd5e2f071a3d7068ba6",
    "vstd-test-runtime-execution-regressions": "sha256:d5d285f4690f8e0a12edbf08823c9729f8d674c1f5d1f10e30b9dccb4ec8f71c",
}

_PRE_APPLICABILITY_OBLIGATION_PROJECTIONS = {
    "vstd-package-graph-contract": "sha256:40b599e44ffcef00f6c9f1e0326935a21a1c8ef1f7f91c5f6bbf78d9411c198b",
    "vstd-package-worker-exchange": "sha256:00d989827973cc7d5b559ee24686e6a375010bb90f4a4540a61d748ec614e2a0",
    "vstd-repository-admission-assets": "sha256:17faa7c306181fe09b1e56df85d0b1d1f26b0ec4b6d15c9598c6cc361052a068",
    "vstd-test-namespace-admission-regressions": "sha256:fc26298b2944bcfbed51312a949def09ed8dcc65ddeb879511694bb54a096d7f",
    "vstd-test-polish-regressions": "sha256:394aedefe1166badf2abe571de372c3dee83cd2a4473deaf41c300f5ae0c7f62",
    "vstd-test-runtime-execution-regressions": "sha256:a52a56a47c42bfef1d8bff3a32b3bb12fcd1c01fd105aa0ec72d07363ce34266",
}


# One maintainer-reviewed HARNESS transition is installed: the prior root
# denominator, the frozen source catalog, current direct-launch discovery, and
# the resulting rebound denominator.  Every component is exact so this cannot
# turn an arbitrary source or review change into an automatic refresh.
_PACKAGE_HARNESS_REVIEW_TRANSITION = {
    "prior": "sha256:b2141e22938d2f98357cc33e3c1d3106bd44987ce903d91a920b90e1bf3db4c4",
    "catalog": "sha256:62a2db6792188715cb44beefce1945f7a2a773069b3b186c381e03982619ce71",
    "observed": "sha256:fb524c3c0f598d15cfc087959e42e5d428ab462898679514da4cb6467fc149fb",
    "refreshed": "sha256:3e16e79c7b296e9d0c1e14e6eda4550c356e58a18cc6059862d2aa1409fff147",
}

# The bounded workflow worker replaced subprocess.run with subprocess.Popen so
# it can stop a child while output is still over capacity.  That changes a
# launch identity and call digest, not merely a source location.  The normal
# refresh path must therefore reject it.  This one maintainer-reviewed advance
# binds the selected predecessor, reviewed catalog, live discovery and exact
# result independently; the CLI still requires select+refresh+advance.
_PACKAGE_HARNESS_IDENTITY_TRANSITION = {
    "prior": "sha256:3e16e79c7b296e9d0c1e14e6eda4550c356e58a18cc6059862d2aa1409fff147",
    "catalog": "sha256:d4d5b5cc0f50a31c68046c333c41e9b7aea9dbbbb97b65a1d534e1f1c5879e72",
    "observed": "sha256:8505de5c123ef9d3ceb9c035a2bd80a5a546453aa5b5e7bd4d33f27894a780d7",
    "refreshed": "sha256:f1b87307f4fc6a379d77f9e50c370607c0a2c5694bde7abc19876824876f5900",
}
_PACKAGE_HARNESS_IDENTITY_REPLACEMENT = {
    "prior": (
        "src/verifier/runtime/namespace_workflows.py|"
        "scope=<module>.<locals>._run|callee=subprocess.run|ordinal=1"
    ),
    "current": (
        "src/verifier/runtime/namespace_workflows.py|"
        "scope=<module>.<locals>._run|callee=subprocess.Popen|ordinal=1"
    ),
}


# The reviewed 32 -> 40 HARNESS denominator advance is one closed transition.
# The predecessor is the admitted 32-row denominator, the successor is the
# frozen 40-row catalog, and the observed denominator is live discovery.  The
# tenth added launch is the MODEL corrigibility isolated worker (reviewed
# 2026-10-16; see the catalog comment in package_harness_applicability).  Each
# removed, added, call-changed, annotation-changed, or source-only launch is
# pinned by the digest of its reviewed projection.  Source-only drift is bounded
# to rows whose call and annotation are unchanged; refresh rebinds their bytes.
_PACKAGE_HARNESS_SCOPE_TRANSITION = {
    "prior": "sha256:f1b87307f4fc6a379d77f9e50c370607c0a2c5694bde7abc19876824876f5900",
    "catalog": "sha256:4e2ae1e4c30455eaecb8b56215db9467e0e544101ec3f540ac7f4a2bf7216af2",
    "observed": "sha256:10a7ab33711a0fe715799be59e79c9a8cc16b41193398e5b12c24107a72e549e",
    "refreshed": "sha256:4e2ae1e4c30455eaecb8b56215db9467e0e544101ec3f540ac7f4a2bf7216af2",
    "removed": {
        "src/verifier/core/run.py|scope=<module>.<locals>.capture_run|callee=subprocess.run|ordinal=1": "sha256:3478f3107f282cef94d395df4e2a7a1922c4c8c5ecb6e368468cb132d09b706c",
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>.execute_bound|callee=subprocess.run|ordinal=1": "sha256:7e55502c5603d834eacd91bcd0e8fc2fadd2efb125dbe225648ba5a2a0acf842",
    },
    "added": {
        "src/verifier/domains/contracts/model_corrigibility.py|scope=<module>.<locals>._invoke_worker|callee=subprocess.run|ordinal=1": "sha256:ae932c63e674adc2510f381ad5190ea51f4c35fe93a3236cb4fe866ce498a77e",
        "extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=3": "sha256:6bc266601b9acf7cbce4bc19e3b88cf08382bb38e8bd913a5fc9417b5514353f",
        "extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=4": "sha256:8ec186cf11a33eaef3ec51c4a7527daee36da09dfe43845d10ae37f40ddc026b",
        "extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=5": "sha256:42b7f366228ce9c3770ba718159d88f6ceb9ba6313994e79709e34b100e03052",
        "extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=6": "sha256:9a91dba58e3281ae8653701bfa89f21bd76b8f6a123a4b911840f8719e12c560",
        "src/verifier/core/owned_process.py|scope=<module>.<locals>.PosixOwnedTree.<locals>.launch|callee=subprocess.Popen|ordinal=1": "sha256:97a81aeaba57c680ffbba637a0090690462703428782dd1d6acb5c156131e3b3",
        "src/verifier/runtime/added_kind_behavioral_routes.py|scope=<module>.<locals>.retained_policy_observations|callee=subprocess.run|ordinal=1": "sha256:fd3232cc3260594be8eb50cd2b94a172efba5f75624ebd392b9b6bafe78f00e1",
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1": "sha256:bfc3dfe2a4d59a8051ca8de00d7dbf4168739ffcda8cdbc480e18175da3f228a",
        "src/verifier/runtime/policy_enforcement_execution.py|scope=<module>.<locals>._repository_state|callee=subprocess.run|ordinal=1": "sha256:de3a8174f08563e06ef931bb752eddb42df66fc2716a5b9065260e121178771c",
        "src/verifier/runtime/policy_enforcement_routes.py|scope=<module>.<locals>.evaluate_routes|callee=subprocess.run|ordinal=1": "sha256:c104b1102402a99fac46785ea8d2459ce1baab2a2e8b4c6ff3381cf0ad41cc1f",
    },
    "call_changed": {
        "extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=2": "sha256:af71ae745a3010fcdefc004d018acd4933af392bd64fc7b96c5ded560555b6cd",
        "src/verifier/hardware/adapters/amd.py|scope=<module>.<locals>.AmdAdapter.<locals>.discover|callee=subprocess.run|ordinal=1": "sha256:cb073a9ca847525b1cf0c22dc3d75183c2660719ec3f72667c548a6e88e8473f",
        "src/verifier/hardware/adapters/nvidia.py|scope=<module>.<locals>.NvidiaAdapter.<locals>.discover|callee=subprocess.run|ordinal=1": "sha256:ff1739d0f385d1a117ce28ecd71d5ade19560d8a5c040d2868d846ce33107b6b",
        "src/verifier/runtime/self_polish_estate.py|scope=<module>.<locals>._run_git|callee=subprocess.run|ordinal=1": "sha256:3e127580129887c75b95fbc41557cd0710f1e60fa3e294890ffb4fbe5244eb98",
    },
    "annotation_changed": {
        "extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=1": "sha256:187ef6e614961ef80b9b42921f2beccd58bce5637f3ef69a270e73d4eddb820c",
    },
    "source_only": {
        "src/verifier/domains/contracts/sim_resource_fresh.py|scope=<module>.<locals>._run|callee=subprocess.run|ordinal=1": "sha256:db0850024737ac46673082b0724e6e08697ac8db22e0e072ddbe5b34187e8a4e",
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": "sha256:e90dc3fb2279cbad60275361e0ad920457198f3e828391efbf682afa3b33ce06",
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": "sha256:51a4dab4c5c3fef96b585fd0234e2fce48ac6074ad7c724b2f178e1b4d94344b",
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d",
        "src/verifier/runtime/worker_protocol_worker.py|scope=<module>.<locals>.observe.<locals>.capture|callee=subprocess.run|ordinal=1": "sha256:c35ce69ab1e97e456b8806e17dfa0489cc07468f3cd705d9a4579d2f4ce42b93",
    },
}

# The current closed transition advances the admitted 40-row denominator to
# the 45 reviewed launches that include Tier-zero reasoning.  The old 32 -> 40
# specification above remains available to validate historical receipts; it is
# not generalized into permission for an arbitrary launch-set change.
_PACKAGE_HARNESS_REASONING_SCOPE_TRANSITION = {
    "prior": "sha256:e052c489204bf14647da1175a10d76ee8d75ffb22558375dec44c9d81f758e9b",
    "catalog": "sha256:0a7c579ca3f651f3496873515e57b1a21ee769178e3e3909bd95b96c2b04d714",
    "observed": "sha256:552dc3cb906694bf37af156917ebf05af750d086e0308ef1f3a315e63550c0ce",
    "refreshed": "sha256:0a7c579ca3f651f3496873515e57b1a21ee769178e3e3909bd95b96c2b04d714",
    "removed": {},
    "added": {
        "src/verifier/runtime/tier_zero_reasoning/conditional_dispatch.py|scope=<module>.<locals>._git_python_files|callee=subprocess.run|ordinal=1": "sha256:b2751adc4e5510f874eec35e2a9c2f6b21074eb957a55d3a40fa5b6c33aeffaa",
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1": "sha256:e84c8930cb35b5b43aba1203367928ddf710d4e2d90fea01832168cc73d47076",
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._step|callee=subprocess.run|ordinal=1": "sha256:7e9ffdceee9cfd7d675011d98820526a8692fadd8a102bc3b82d6c854267d5ce",
        "src/verifier/runtime/tier_zero_reasoning/reasons_check.py|scope=<module>.<locals>.coordinate.<locals>.git|callee=subprocess.run|ordinal=1": "sha256:0bddd71b936eaaf652e600dbc65e4103eeff0e9d72ffa345e431c2361f369574",
        "src/verifier/runtime/tier_zero_reasoning/witness_runner.py|scope=<module>.<locals>.run_one|callee=subprocess.run|ordinal=1": "sha256:cdef245072f5f82526c8bba099137c0958fd2dcb1002434f4a21bf777bd38b98",
    },
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/self_polish_estate.py|scope=<module>.<locals>._run_git|callee=subprocess.run|ordinal=1": "sha256:42c355ff0a4160d9d900b7a7f226aa4009979e17af6d8c4ca0440c5e82be8e50",
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d",
    },
}

# The one-root-reason change makes obligation claims exact, checked and
# load-bearing, and changes the integrated reconciliation from broad role
# coverage to one REQUIRED reason per compiled object/coordinate obligation.
# The three existing process launches did not change identity, call AST or
# reviewed runtime gaps; their enclosing source ASTs and bytes did.  Bind that
# exact successor instead of treating arbitrary future source drift as review.
_PACKAGE_HARNESS_REASON_OBLIGATION_TRANSITION = {
    "prior": "sha256:0a7c579ca3f651f3496873515e57b1a21ee769178e3e3909bd95b96c2b04d714",
    "catalog": "sha256:6208b18e3249f90f745afdf98d51a9943a427b2f7178fd4e90fb22d793507869",
    "observed": "sha256:9899ba47e087133537ecbfc6807868505e497029caf5e94549799f76614c1265",
    "refreshed": "sha256:6208b18e3249f90f745afdf98d51a9943a427b2f7178fd4e90fb22d793507869",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1": "sha256:e84c8930cb35b5b43aba1203367928ddf710d4e2d90fea01832168cc73d47076",
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._step|callee=subprocess.run|ordinal=1": "sha256:7e9ffdceee9cfd7d675011d98820526a8692fadd8a102bc3b82d6c854267d5ce",
        "src/verifier/runtime/tier_zero_reasoning/reasons_check.py|scope=<module>.<locals>.coordinate.<locals>.git|callee=subprocess.run|ordinal=1": "sha256:0bddd71b936eaaf652e600dbc65e4103eeff0e9d72ffa345e431c2361f369574",
    },
}

# Three reviewed source-only changes followed the one-root-reason transition:
# package execution replaced a dynamic obligation setattr with the equivalent
# explicit attribute assignment, the policy route fixture replaced a generic
# monkeypatch helper with enumerated engine seams, and the integrated reason
# checker gained the remaining Tier-zero obligations.  Their launch identities,
# call ASTs, necessity reasons, dispositions and unobserved gaps are unchanged.
# Bind this exact predecessor, catalog and live discovery instead of allowing a
# general whole-source AST refresh.
_PACKAGE_HARNESS_SOURCE_AST_REFRESH_TRANSITION = {
    "prior": "sha256:6208b18e3249f90f745afdf98d51a9943a427b2f7178fd4e90fb22d793507869",
    "catalog": "sha256:a8f35094ebd4ce9a5f4dec6172fafcce3876b0ce458342c8d5ac78ad72bd8640",
    "observed": "sha256:c79b0e8d3d73ba5557eda812f4cbb4c0c171bdf1c1fa155882a5802dff7f424d",
    "refreshed": "sha256:a8f35094ebd4ce9a5f4dec6172fafcce3876b0ce458342c8d5ac78ad72bd8640",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1": "sha256:bfc3dfe2a4d59a8051ca8de00d7dbf4168739ffcda8cdbc480e18175da3f228a",
        "src/verifier/runtime/policy_enforcement_routes.py|scope=<module>.<locals>.evaluate_routes|callee=subprocess.run|ordinal=1": "sha256:c104b1102402a99fac46785ea8d2459ce1baab2a2e8b4c6ff3381cf0ad41cc1f",
        "src/verifier/runtime/tier_zero_reasoning/reasons_check.py|scope=<module>.<locals>.coordinate.<locals>.git|callee=subprocess.run|ordinal=1": "sha256:0bddd71b936eaaf652e600dbc65e4103eeff0e9d72ffa345e431c2361f369574",
    },
}

# Documented applicability now carries the sole authored reasons.vstd decisions
# into both Python and Node reconciliation and binds their exact digest into the
# admission receipt.  The four direct launches in the two enclosing sources keep
# the same identities, call ASTs, necessity reasons, dispositions and unobserved
# gaps.  This closed transition reviews only their exact source-wide AST and byte
# successors; it does not permit a future source-only refresh by analogy.
_PACKAGE_HARNESS_DOCUMENTED_APPLICABILITY_TRANSITION = {
    "prior": "sha256:a8f35094ebd4ce9a5f4dec6172fafcce3876b0ce458342c8d5ac78ad72bd8640",
    "catalog": "sha256:48bbe1eaa407b3db0f48b4cd42c2a3e52af419ab37828979bd2dd99967241453",
    "observed": "sha256:b1191f34fc560d9ac4cabf255958263018e1a042fbe70a0459a430681d63bd72",
    "refreshed": "sha256:48bbe1eaa407b3db0f48b4cd42c2a3e52af419ab37828979bd2dd99967241453",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": "sha256:e90dc3fb2279cbad60275361e0ad920457198f3e828391efbf682afa3b33ce06",
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": "sha256:51a4dab4c5c3fef96b585fd0234e2fce48ac6074ad7c724b2f178e1b4d94344b",
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1": "sha256:e84c8930cb35b5b43aba1203367928ddf710d4e2d90fea01832168cc73d47076",
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._step|callee=subprocess.run|ordinal=1": "sha256:7e9ffdceee9cfd7d675011d98820526a8692fadd8a102bc3b82d6c854267d5ce",
    },
}

# A documented APPLIES reason may now retain obligations when a compiled
# DOES_NOT_APPLY cell lacks established non-applicability evidence.  This changes
# only the enclosing source ASTs and byte/line bindings for Tier-zero closure,
# reason selection (two launches), and the reason checker.  The four launch
# identities, call ASTs, necessity annotations, dispositions, and unobserved gaps
# are unchanged.  Bind this exact successor; future source drift remains outside
# the transition.
_PACKAGE_HARNESS_CONSERVATIVE_APPLIES_TRANSITION = {
    "prior": "sha256:48bbe1eaa407b3db0f48b4cd42c2a3e52af419ab37828979bd2dd99967241453",
    "catalog": "sha256:417c0bfa009a105c80e67ca27df18c8032fa02e25119b9c7ce5724c32fcbeb43",
    "observed": "sha256:29d55c5358303d6a6c84bcf101f3d97314bac0ce054fa8439f279ca1eed54b2e",
    "refreshed": "sha256:417c0bfa009a105c80e67ca27df18c8032fa02e25119b9c7ce5724c32fcbeb43",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d",
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1": "sha256:e84c8930cb35b5b43aba1203367928ddf710d4e2d90fea01832168cc73d47076",
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._step|callee=subprocess.run|ordinal=1": "sha256:7e9ffdceee9cfd7d675011d98820526a8692fadd8a102bc3b82d6c854267d5ce",
        "src/verifier/runtime/tier_zero_reasoning/reasons_check.py|scope=<module>.<locals>.coordinate.<locals>.git|callee=subprocess.run|ordinal=1": "sha256:0bddd71b936eaaf652e600dbc65e4103eeff0e9d72ffa345e431c2361f369574",
    },
}

# Namespace classification now emits the same complete obligation and decision
# graph in a lossless normalized representation: exact obligation contracts are
# shared once, and deterministic profile constants remain explicitly
# reconstructable.  The two existing namespace-admission launches keep their
# identities, call ASTs, necessity annotations, dispositions, and gaps.  Only
# their enclosing source bytes/AST advance, so this transition authorizes that
# exact two-row successor and no general source refresh.
_PACKAGE_HARNESS_NORMALIZED_OUTPUT_TRANSITION = {
    "prior": "sha256:417c0bfa009a105c80e67ca27df18c8032fa02e25119b9c7ce5724c32fcbeb43",
    "catalog": "sha256:158951050ab27c2f2fee975bc3b85c8c7bc1592f100659e764f44980ecfa0a6b",
    "observed": "sha256:067d1bfaec6089f6388d77acfb4564321c6d1456d9a5c5ba66bb4e2f280255e4",
    "refreshed": "sha256:158951050ab27c2f2fee975bc3b85c8c7bc1592f100659e764f44980ecfa0a6b",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": "sha256:e90dc3fb2279cbad60275361e0ad920457198f3e828391efbf682afa3b33ce06",
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": "sha256:51a4dab4c5c3fef96b585fd0234e2fce48ac6074ad7c724b2f178e1b4d94344b",
    },
}

# The consequence compiler now supplies the independent Node reconciler with
# the exact catalog/compiler decisions that distinguish native structural roles
# from nonstructural retained APPLIES roles.  The sole authored decisions remain
# in reasons.vstd; this changes only the two namespace-admission source-wide AST,
# byte, and line bindings.  Launch identities, call ASTs, review annotations,
# dispositions, and explicit gaps are unchanged.  Pin the exact predecessor,
# frozen successor, and live discovery so later source drift still fails closed.
_PACKAGE_HARNESS_CONSEQUENCE_PARITY_TRANSITION = {
    "prior": "sha256:158951050ab27c2f2fee975bc3b85c8c7bc1592f100659e764f44980ecfa0a6b",
    "catalog": "sha256:51aa2b7320dd56096c0af67a745a628b9951ab8431ee6f8f02d80ea24006e062",
    "observed": "sha256:16ba0fc5bc1999c62e75bed15f7b97573c962a36cb197ebe565f31cebae2c913",
    "refreshed": "sha256:51aa2b7320dd56096c0af67a745a628b9951ab8431ee6f8f02d80ea24006e062",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": "sha256:e90dc3fb2279cbad60275361e0ad920457198f3e828391efbf682afa3b33ce06",
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": "sha256:51a4dab4c5c3fef96b585fd0234e2fce48ac6074ad7c724b2f178e1b4d94344b",
    },
}

# Tier-zero exposed-surface closure now consumes the already installed native
# applicability verifier for the three exact repository-boundary sentinels.
# The independent Node reconciliation launch itself is unchanged: its identity,
# call AST, necessity annotation, disposition, and explicit gaps are identical.
# Only the enclosing tier_zero.py source-wide AST, bytes, and line coordinate
# advance.  Bind that exact predecessor, catalog successor, and live discovery;
# no later source drift is accepted by analogy.
_PACKAGE_HARNESS_TIER_ZERO_BOUNDARY_TRANSITION = {
    "prior": "sha256:51aa2b7320dd56096c0af67a745a628b9951ab8431ee6f8f02d80ea24006e062",
    "catalog": "sha256:0d8cf9f72cb3a65f8b8578caa107da5e14c40e78d7e67bb5279f484b38578877",
    "observed": "sha256:d85b73073b06f873a56ecc0c307a5d8aa76d6ed97581320ee99d5b70a05580e9",
    "refreshed": "sha256:0d8cf9f72cb3a65f8b8578caa107da5e14c40e78d7e67bb5279f484b38578877",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d",
    },
}

# Tier zero now composes checked reasons.vstd applicability answers with the
# source catalog so they retain obligations without becoming source-role
# claims.  The Node reconciliation launch is untouched: identity, call AST,
# annotation, disposition, gaps, and line coordinate are identical.  Only the
# enclosing tier_zero.py source bytes and source-wide AST advance.
_PACKAGE_HARNESS_TIER_ZERO_REASON_RETENTION_TRANSITION = {
    "prior": "sha256:0d8cf9f72cb3a65f8b8578caa107da5e14c40e78d7e67bb5279f484b38578877",
    "catalog": "sha256:d939b2569f8448f7fd3eda24f0448b0d0e41bb7bef8ed2eb179b42d368a25268",
    "observed": "sha256:1810dfa127ace3f2cfb2ed4f1440944dc1c607cfc7506b4517a5469d992d7f92",
    "refreshed": "sha256:d939b2569f8448f7fd3eda24f0448b0d0e41bb7bef8ed2eb179b42d368a25268",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d",
    },
}

# Tier zero now narrows checked applicability answers to the original 25-kind
# denominator before handing them to the source catalog.  The Node launch is
# still identical in identity, call AST, annotation, disposition, gaps, and
# line coordinate; only its enclosing source bytes and source-wide AST move.
_PACKAGE_HARNESS_TIER_ZERO_RETENTION_DENOMINATOR_TRANSITION = {
    "prior": "sha256:d939b2569f8448f7fd3eda24f0448b0d0e41bb7bef8ed2eb179b42d368a25268",
    "catalog": "sha256:29ec4aac8238abd1ebfe02a9f771ea91d99ddb24cf303e560e3479c1a4e186d7",
    "observed": "sha256:07dcd3994e0c99bb4575429c023ad56668ccd7cb9075820f9db2311888636c23",
    "refreshed": "sha256:29ec4aac8238abd1ebfe02a9f771ea91d99ddb24cf303e560e3479c1a4e186d7",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d",
    },
}

# Package-graph reconciliation already admits a four-times larger bounded wire
# and output envelope than the standard profile.  Its deadline now scales by
# the same finite factor so the independent Node reader can complete on the
# admitted package graph under load.  Both direct-launch calls are unchanged in
# identity, call AST, necessity annotation, disposition, and explicit gaps;
# only namespace_admission.py source bytes, source-wide AST, and line positions
# advance.  This transition accepts only that exact predecessor and successor.
_PACKAGE_HARNESS_NAMESPACE_RECONCILIATION_TIMEOUT_TRANSITION = {
    "prior": "sha256:29ec4aac8238abd1ebfe02a9f771ea91d99ddb24cf303e560e3479c1a4e186d7",
    "catalog": "sha256:4d766822cb5d034c4925200e9ba8cd385c9768eeaf02c2396c43dc6407753c65",
    "observed": "sha256:155ee97031546d25b220f275824c6ccb0f635edd0ad214b369db4b7d9d0da596",
    "refreshed": "sha256:4d766822cb5d034c4925200e9ba8cd385c9768eeaf02c2396c43dc6407753c65",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": "sha256:e90dc3fb2279cbad60275361e0ad920457198f3e828391efbf682afa3b33ce06",
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": "sha256:51a4dab4c5c3fef96b585fd0234e2fce48ac6074ad7c724b2f178e1b4d94344b",
    },
}

# The sole authored reason ledger now contains the complete Tier-one package
# denominator. Raising its finite selector capacity changes only the enclosing
# source bytes and canonical AST for the two existing integration launches; the
# launch identities, call ASTs, reviewed reasons, and unobserved gaps are fixed.
_PACKAGE_HARNESS_ROOT_REASON_CAPACITY_TRANSITION = {
    "prior": "sha256:4d766822cb5d034c4925200e9ba8cd385c9768eeaf02c2396c43dc6407753c65",
    "catalog": "sha256:9f4e25c99ea1586e32d5451438e75f00f91ad61311ff9bfdc64db3cc5757af31",
    "observed": "sha256:c9de0473764c27198fa37185566cbf5dfaa084775fda9673bf4a1181bfc22b3b",
    "refreshed": "sha256:9f4e25c99ea1586e32d5451438e75f00f91ad61311ff9bfdc64db3cc5757af31",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1": "sha256:e84c8930cb35b5b43aba1203367928ddf710d4e2d90fea01832168cc73d47076",
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._step|callee=subprocess.run|ordinal=1": "sha256:7e9ffdceee9cfd7d675011d98820526a8692fadd8a102bc3b82d6c854267d5ce",
    },
}

# The numeric Tier-2 fresh SIM checker now reports the exact retained negative
# refusal detail after a malformed evidence binding.  Its isolated interpreter
# launch is unchanged in identity, call AST, necessity annotation,
# disposition, and gaps.  Only the enclosing source bytes, canonical AST, and
# line coordinate advance through this exact reviewed transition.
_PACKAGE_HARNESS_FRESH_SIM_REFUSAL_TRANSITION = {
    "prior": "sha256:9f4e25c99ea1586e32d5451438e75f00f91ad61311ff9bfdc64db3cc5757af31",
    "catalog": "sha256:72c5e90c2204fcc5d7b92ca8dee10e722e99b08f491dcd3cf783ff96c927d299",
    "observed": "sha256:c8155a97a9f2f3df8832ebd58dc80679a07a94651a34f0a118dcda7a7581ef78",
    "refreshed": "sha256:72c5e90c2204fcc5d7b92ca8dee10e722e99b08f491dcd3cf783ff96c927d299",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/domains/contracts/sim_resource_fresh.py|scope=<module>.<locals>._run|callee=subprocess.run|ordinal=1": "sha256:db0850024737ac46673082b0724e6e08697ac8db22e0e072ddbe5b34187e8a4e",
    },
}

# The fixed worker-PROTOCOL specimen contains two sequential 30-second peer
# launches, so its owned outer process now uses the adapter's reviewed
# 90-second compositional ceiling.  The trusted subprocess seam itself is
# unchanged in identity, call AST, review annotation, disposition, and gaps.
# Only package_execution.py source bytes, source-wide AST, and line coordinate
# advance through this exact predecessor/catalog/discovery transition.
_PACKAGE_HARNESS_WORKER_PROTOCOL_TIMEOUT_TRANSITION = {
    "prior": "sha256:72c5e90c2204fcc5d7b92ca8dee10e722e99b08f491dcd3cf783ff96c927d299",
    "catalog": "sha256:cb6da648773214da6dc76fb394198abc38889b0eed835989fa85189b48640fd2",
    "observed": "sha256:78e112e82990042eccbecf7416632f76af05686bd53a29e7cc9c041196a773d4",
    "refreshed": "sha256:cb6da648773214da6dc76fb394198abc38889b0eed835989fa85189b48640fd2",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1": "sha256:bfc3dfe2a4d59a8051ca8de00d7dbf4168739ffcda8cdbc480e18175da3f228a",
    },
}

# The manifest worker now counts the actual exclusive-create and replacement
# edges so TRANSACTION-3.3 and TRANSACTION-3.4 can enforce an exact one-attempt
# ceiling.  Its private Git initialization launch is unchanged in identity,
# call AST, reviewed necessity, disposition, gaps, and line coordinate.  Only
# the enclosing worker bytes and source-wide AST advance through this exact
# predecessor/catalog/discovery transition; later source drift still refuses.
_PACKAGE_HARNESS_MANIFEST_RETRY_LIMIT_TRANSITION = {
    "prior": "sha256:cb6da648773214da6dc76fb394198abc38889b0eed835989fa85189b48640fd2",
    "catalog": "sha256:0b78ade9e3fda883da9567732ec8b8903bbf6653c329894563c3e01cdfa78766",
    "observed": "sha256:71edbd97ac7ebcee5573a659dd993ef4e996519f645dbeafcbef1af44b175c2a",
    "refreshed": "sha256:0b78ade9e3fda883da9567732ec8b8903bbf6653c329894563c3e01cdfa78766",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/manifest_write_worker.py|scope=<module>.<locals>.observe.<locals>.repository|callee=subprocess.run|ordinal=1": "sha256:c1970d11cb0c3d4966706355259dab1b826d922580b390ee48bad03526b742e0",
    },
}

# PRDEL v2 now admits the package's large exact ledgers under a larger but still
# finite snapshot window.  Its Git wrapper carries the selected output ceiling
# explicitly and rejects values outside the reviewed maximum.  The direct
# subprocess call retains its identity, call AST, necessity annotation,
# disposition, and gaps; only prdel.py bytes, source-wide AST, and line move.
# This closed transition binds that exact predecessor and successor, so no
# later PRDEL source drift can inherit this review by analogy.
_PACKAGE_HARNESS_PRDEL_LARGE_ARTIFACT_TRANSITION = {
    "prior": "sha256:0b78ade9e3fda883da9567732ec8b8903bbf6653c329894563c3e01cdfa78766",
    "catalog": "sha256:de0a6c12eb9926bf62b4756bbd71f9f7402f8e3a26b98ac22388ae4b2aaa313b",
    "observed": "sha256:d586b50d242e67e9444aab127e38655312dbafc90dae78b3b1deb8a1505a774f",
    "refreshed": "sha256:de0a6c12eb9926bf62b4756bbd71f9f7402f8e3a26b98ac22388ae4b2aaa313b",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/prdel.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1": "sha256:4558dd1bd17e34bec8a37d82917494ba88d0d24cb02c303730e46275c2a42d1d",
    },
}
# Retaining an authored APPLIES reason after the registry adopts the same
# classification changes tier_zero.py's source-wide AST.  The Node launch call,
# complete launch denominator and review annotations are unchanged.  Bind this
# exact predecessor and reviewed successor rather than accepting general AST drift.
_PACKAGE_HARNESS_ADOPTED_REASON_TRANSITION = {
    "prior": "sha256:3b737c2addce229838959b55184754f5ea32577e3612ad222b5a776ba395be94",
    "catalog": "sha256:9a776b64935f2dc4f734d800b7024745743efa0a514ba0786e959cc9a88ed434",
    "observed": "sha256:054282d3db639ffe68b857dd19f34fa6d2845ec7b96abf354b61b8e72a31810f",
    "refreshed": "sha256:9a776b64935f2dc4f734d800b7024745743efa0a514ba0786e959cc9a88ed434",
    "removed": {},
    "added": {},
    "call_changed": {},
    "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d",
    },
}
_PACKAGE_HARNESS_TOML_COMPATIBILITY_TRANSITION = {
    "prior": "sha256:9a776b64935f2dc4f734d800b7024745743efa0a514ba0786e959cc9a88ed434",
    "catalog": "sha256:76ed0e7b4eab967d2e6ad43dbbb54e8292bcad351b5008d3421ed68ec450e373",
    "observed": "sha256:7aa42a80f6ddbe310f455188ccc44c0efdbfc010b1bf692fe7af7d4e026a38f2",
    "refreshed": "sha256:76ed0e7b4eab967d2e6ad43dbbb54e8292bcad351b5008d3421ed68ec450e373",
    "removed": {}, "added": {}, "call_changed": {}, "annotation_changed": {},
    "source_only": {
        "src/verifier/runtime/self_polish_estate.py|scope=<module>.<locals>._run_git|callee=subprocess.run|ordinal=1": "sha256:42c355ff0a4160d9d900b7a7f226aa4009979e17af6d8c4ca0440c5e82be8e50",
    },
}
_PACKAGE_HARNESS_PORCELAIN_PROVENANCE_TRANSITION = {
    "prior": "sha256:76ed0e7b4eab967d2e6ad43dbbb54e8292bcad351b5008d3421ed68ec450e373",
    "catalog": "sha256:27fb6abdc76591834872e3f5c98058eb18a0779cf431d8913be12a38e7d6624e",
    "observed": "sha256:a90e5dce0d82e6e5252633f99f4371e3a6fdbfde59c76c5efb0b64955237706d",
    "refreshed": "sha256:27fb6abdc76591834872e3f5c98058eb18a0779cf431d8913be12a38e7d6624e",
    "removed": {}, "added": {}, "call_changed": {}, "annotation_changed": {},
    "source_only": {
        "src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=1": "sha256:f26fd61eca9141626f7a0dd114a916776487c0ecbe6edf918c466ca1ed39982a",
        "src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=2": "sha256:79f30656ac654d3d28f63feed3f7dcb985a69dc848da1d1d6d391a8347c21957",
        "src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=3": "sha256:a0214b38aeb44cd1ea7d9d361c0a6b1781bf63fd1d8ace6a90aff15de80bc91a",
        "src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=4": "sha256:c7ad7e992a6da08aca596e8bf4e053148aa94cc76a1af16f6a5d600bfa5c60f7",
        "src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=5": "sha256:3bcb8d6700c9fc2cd4c1b94af4df73ff91ce2176f286b55b23c664d21c5aedcc",
    },
}
_PACKAGE_HARNESS_MODEL_TEST_KEY_V2_TRANSITION = {
    "prior": "sha256:27fb6abdc76591834872e3f5c98058eb18a0779cf431d8913be12a38e7d6624e",
    "catalog": "sha256:b62655d0332ab79341a189c76378ea6c5f03f778f70efcab083e68c5c320e58f",
    "observed": "sha256:f95a86464e3ba5a4f77c399c2d72b04a7d9c7362a6776381cbdfcb84b5aafad8",
    "refreshed": "sha256:b62655d0332ab79341a189c76378ea6c5f03f778f70efcab083e68c5c320e58f",
    "removed": {}, "added": {}, "call_changed": {}, "annotation_changed": {},
    "source_only": {
        "src/verifier/domains/contracts/model_corrigibility.py|scope=<module>.<locals>._invoke_worker|callee=subprocess.run|ordinal=1": "sha256:ae932c63e674adc2510f381ad5190ea51f4c35fe93a3236cb4fe866ce498a77e",
    },
}
# Review the exact successor of the retained 45-launch denominator. The two
# namespace admission call sites keep their function bodies, the secret-gate
# receipt change retains its launch, and the estate parser relocation keeps
# its Git launch. Source-wide digest changes remain limited to these rows.
_PACKAGE_HARNESS_NAMESPACE_PROFILE_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:f5411194291d8287f9a1c2e1552f1e79a28f085c9305d03490f5e28dcb138ce3",
    "observed": "sha256:9dd16b01b582eee00540fe2589b9597971a4cde6ff71d1a7999bb9f65d4a0013",
    "prior": "sha256:b62655d0332ab79341a189c76378ea6c5f03f778f70efcab083e68c5c320e58f",
    "refreshed": "sha256:f5411194291d8287f9a1c2e1552f1e79a28f085c9305d03490f5e28dcb138ce3",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": "sha256:e90dc3fb2279cbad60275361e0ad920457198f3e828391efbf682afa3b33ce06",
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": "sha256:51a4dab4c5c3fef96b585fd0234e2fce48ac6074ad7c724b2f178e1b4d94344b",
        "src/verifier/runtime/secret_gate.py|scope=<module>.<locals>._process|callee=subprocess.Popen|ordinal=1": "sha256:27fae73bf604d1ebf59b594de6a760ffc69e1f740e95500d946b85085bc3d9e2",
        "src/verifier/runtime/self_polish_estate.py|scope=<module>.<locals>._run_git|callee=subprocess.run|ordinal=1": "sha256:42c355ff0a4160d9d900b7a7f226aa4009979e17af6d8c4ca0440c5e82be8e50"
    }
}
# Tier-zero enrollment passes checked documentary reason authority into original-kind
# closure. The Node reconciliation callable, line, call AST and observation
# annotations are unchanged. Only this exact whole-file source advance is enrolled.
_PACKAGE_HARNESS_V9_TIER_ZERO_ENROLLMENT_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:d642c00559d16c9ab3c16c48c8a2b12aa58f6a96f94b4bfe1772099d64592c7c",
    "observed": "sha256:5f68fe721f8d9ae8c18038e18973df738a888f1391c8ab17ae3d61ea7c50160e",
    "prior": "sha256:f5411194291d8287f9a1c2e1552f1e79a28f085c9305d03490f5e28dcb138ce3",
    "refreshed": "sha256:d642c00559d16c9ab3c16c48c8a2b12aa58f6a96f94b4bfe1772099d64592c7c",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d"
    }
}
# Schema-ACTOR enrollment changes the Tier-zero file outside the Node launch.
# Reconciliation call, arguments, source location and annotations remain exact.
_PACKAGE_HARNESS_V13_SCHEMA_ACTOR_ENROLLMENT_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:85f3403aaf4bc10c9bcca1b0a5dfa3e4ae5350630fb3cf6eeed8937e24fefdad",
    "observed": "sha256:43f925103137b5776ac4fc6ad8c1158bc28f75a2e47c56812f10a7447a05e127",
    "prior": "sha256:d642c00559d16c9ab3c16c48c8a2b12aa58f6a96f94b4bfe1772099d64592c7c",
    "refreshed": "sha256:85f3403aaf4bc10c9bcca1b0a5dfa3e4ae5350630fb3cf6eeed8937e24fefdad",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d"
    }
}
# The shared literal-schema caller keeps the Tier-zero reconciliation launch unchanged.
# Review admits this exact source-only successor and keeps all earlier transitions.
_PACKAGE_HARNESS_STABLE_LITERAL_SCHEMA_CALLER_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:91f1b0ecd21cc382a3801e2dac835ddf509c03a851d9cc14c2840212feab07f2",
    "observed": "sha256:23f5fb8f4c3844c3fd54c0fdeecf5cf0ddf78faf9dcddc0903f8f47fe7ec924c",
    "prior": "sha256:85f3403aaf4bc10c9bcca1b0a5dfa3e4ae5350630fb3cf6eeed8937e24fefdad",
    "refreshed": "sha256:91f1b0ecd21cc382a3801e2dac835ddf509c03a851d9cc14c2840212feab07f2",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d"
    }
}
# The retained-facet selection call changes the Tier-zero module source binding.
# The selected Node launch and its complete reviewed denominator stay the same.
_PACKAGE_HARNESS_RETAINED_FACET_SELECTION_CALLER_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:4f7239467c201e9dee749a399e0b6d8c63b5217c1d00372c1636216c9d5ad09b",
    "observed": "sha256:87f67b6e612b7cb2029394f68167f2349508b63d2e6af12c48a2a10a2383bb09",
    "prior": "sha256:91f1b0ecd21cc382a3801e2dac835ddf509c03a851d9cc14c2840212feab07f2",
    "refreshed": "sha256:4f7239467c201e9dee749a399e0b6d8c63b5217c1d00372c1636216c9d5ad09b",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1": "sha256:afa546b95d121ab730fc3c21798663ac95e7f6ba6bdcca7c8a8a4655fedc919d"
    }
}
# Artifact delegation changes two enclosing worker sources. The launch call trees,
# participants, necessity annotations and remaining 43 launch records are preserved.
_PACKAGE_HARNESS_WORKER_DELEGATION_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:562c075500bdab49bf3f4eefd1fae3b19bf53cf7b808db6b14208a0e6cf8f390",
    "observed": "sha256:31e262c679a191e962c6153b9ed713ff4ccf7e5d3fbe15556eb551ff912e1606",
    "prior": "sha256:4f7239467c201e9dee749a399e0b6d8c63b5217c1d00372c1636216c9d5ad09b",
    "refreshed": "sha256:562c075500bdab49bf3f4eefd1fae3b19bf53cf7b808db6b14208a0e6cf8f390",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/gate.py|scope=<module>.<locals>.run_pr_gate|callee=subprocess.run|ordinal=1": "sha256:613a712efb26835135cfea8c843b2b9c7330be04efff8fb55f1bd28130748680",
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1": "sha256:bfc3dfe2a4d59a8051ca8de00d7dbf4168739ffcda8cdbc480e18175da3f228a",
        "src/verifier/runtime/worker_protocol_worker.py|scope=<module>.<locals>.observe.<locals>.capture|callee=subprocess.run|ordinal=1": "sha256:c35ce69ab1e97e456b8806e17dfa0489cc07468f3cd705d9a4579d2f4ce42b93"
    }
}
# Registering the transaction authority handler preserves the dispatcher launch call.
_PACKAGE_HARNESS_TRANSACTION_AUTHORITY_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:2fd83640009a5a1166299d1d8fa6b6fa2049b16de4e00073370fc56f4535c417",
    "observed": "sha256:5840d050816a91afecf2a4aa36b4202706e8c1e10818caeaef3a4837474de407",
    "prior": "sha256:562c075500bdab49bf3f4eefd1fae3b19bf53cf7b808db6b14208a0e6cf8f390",
    "refreshed": "sha256:2fd83640009a5a1166299d1d8fa6b6fa2049b16de4e00073370fc56f4535c417",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1": "sha256:bfc3dfe2a4d59a8051ca8de00d7dbf4168739ffcda8cdbc480e18175da3f228a"
    }
}
# The original three launch sources can also advance directly to the same qualified inventory.
_PACKAGE_HARNESS_ORIGINAL_TRANSACTION_AUTHORITY_TRANSITION = {
    **_PACKAGE_HARNESS_WORKER_DELEGATION_TRANSITION,
    **{key: _PACKAGE_HARNESS_TRANSACTION_AUTHORITY_TRANSITION[key]
       for key in ("catalog", "observed", "refreshed")},
}
# Staging retained typed requests changes dispatcher source while preserving its launch call.
_PACKAGE_HARNESS_RETAINED_REQUEST_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:a95f72b78f81560ce3b6b733a85d4a18a09b682652dd7cbfa97e578c890f69a0",
    "observed": "sha256:e6ce52df8ab3fa64059b6075aead0bd94c414fc375d65fc1cd88c36f209792cf",
    "prior": "sha256:2fd83640009a5a1166299d1d8fa6b6fa2049b16de4e00073370fc56f4535c417",
    "refreshed": "sha256:a95f72b78f81560ce3b6b733a85d4a18a09b682652dd7cbfa97e578c890f69a0",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1": "sha256:bfc3dfe2a4d59a8051ca8de00d7dbf4168739ffcda8cdbc480e18175da3f228a"
    }
}
# The original three launch sources can also advance directly to the same qualified inventory.
_PACKAGE_HARNESS_ORIGINAL_RETAINED_REQUEST_TRANSITION = {
    **_PACKAGE_HARNESS_WORKER_DELEGATION_TRANSITION,
    **{key: _PACKAGE_HARNESS_RETAINED_REQUEST_TRANSITION[key]
       for key in ("catalog", "observed", "refreshed")},
}
_PACKAGE_HARNESS_FIXTURE_RECOVERY_TRANSITION = {
    "added": {
        "src/verifier/runtime/fixture_recovery_inputs.py|scope=<module>.<locals>.stage.<locals>.git|callee=subprocess.run|ordinal=1": "sha256:8fd1e415a9c99c24bdde1c383d4fbd49cf74de17d82987368788d94c5e0197a1"
    },
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:088f2de94fa1feab5bd62b233408d2671ed2c1270a8fdc32d1aefd06afa79c30",
    "observed": "sha256:8feaafa76cb6d1e57ea425b42315c96b6dfa2a8e36bb998d81adc4662f022f1b",
    "prior": "sha256:a95f72b78f81560ce3b6b733a85d4a18a09b682652dd7cbfa97e578c890f69a0",
    "refreshed": "sha256:088f2de94fa1feab5bd62b233408d2671ed2c1270a8fdc32d1aefd06afa79c30",
    "removed": {},
    "source_only": {
        "src/verifier/domains/contracts/sim_resource_fresh.py|scope=<module>.<locals>._run|callee=subprocess.run|ordinal=1": "sha256:db0850024737ac46673082b0724e6e08697ac8db22e0e072ddbe5b34187e8a4e",
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1": "sha256:bfc3dfe2a4d59a8051ca8de00d7dbf4168739ffcda8cdbc480e18175da3f228a"
    }
}
_PACKAGE_HARNESS_PEER_RECOVERY_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:1d6970f18cf291ada192190c7718fae6446449d51126a3d3db656796189d176d",
    "observed": "sha256:8795089f1ce9d3d6269a7211c19a9391260e3be629207ca8d7d9cd6236086036",
    "prior": "sha256:088f2de94fa1feab5bd62b233408d2671ed2c1270a8fdc32d1aefd06afa79c30",
    "refreshed": "sha256:1d6970f18cf291ada192190c7718fae6446449d51126a3d3db656796189d176d",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1": "sha256:bfc3dfe2a4d59a8051ca8de00d7dbf4168739ffcda8cdbc480e18175da3f228a",
        "src/verifier/runtime/worker_protocol_worker.py|scope=<module>.<locals>.observe.<locals>.capture|callee=subprocess.run|ordinal=1": "sha256:c35ce69ab1e97e456b8806e17dfa0489cc07468f3cd705d9a4579d2f4ce42b93"
    }
}
# Gate argument defaults and worker request handling preserve both direct launch calls.
_PACKAGE_HARNESS_GATE_WORKER_SOURCE_TRANSITION = {
    "added": {},
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:62cff1162f0f10865ecfa056c0477970b2c74f8be6b2b3f70c2fb4f6826737d2",
    "observed": "sha256:df14fb3cdd985ab07958a9f04811e1646cee67ca671af3a4b3009ef771479f7a",
    "prior": "sha256:1d6970f18cf291ada192190c7718fae6446449d51126a3d3db656796189d176d",
    "refreshed": "sha256:62cff1162f0f10865ecfa056c0477970b2c74f8be6b2b3f70c2fb4f6826737d2",
    "removed": {},
    "source_only": {
        "src/verifier/runtime/gate.py|scope=<module>.<locals>.run_pr_gate|callee=subprocess.run|ordinal=1": "sha256:613a712efb26835135cfea8c843b2b9c7330be04efff8fb55f1bd28130748680",
        "src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1": "sha256:bfc3dfe2a4d59a8051ca8de00d7dbf4168739ffcda8cdbc480e18175da3f228a"
    }
}
# The MODEL-3.2 Linux backend adds one reviewed launch: the gated, isolated
# fixed-worker child in model_hardware_observation._run_linux (the 47th catalog
# row; see the 2026-12-23 note in package_harness_applicability).  The four
# rows whose live bindings the manifest already carried are rebound in the
# catalog to those same values, so the manifest predecessor and the catalog
# differ only by that addition.  Bind this exact predecessor, catalog and live
# discovery; it is not permission for any other launch-set change.
_PACKAGE_HARNESS_MODEL_HARDWARE_LINUX_TRANSITION = {
    "added": {
        "src/verifier/domains/contracts/model_hardware_observation.py|scope=<module>.<locals>._run_linux|callee=subprocess.Popen|ordinal=1": "sha256:c3711894649bfab6c44d3841a6c39ce74c0d9d3d5aba28e652d65fc30909e7d2"
    },
    "annotation_changed": {},
    "call_changed": {},
    "catalog": "sha256:b15055a92f0c0a5d79cd110b0632ab6a54bfec10373d1e1be0e2d01bc95b255a",
    "observed": "sha256:670c9525509870720810ed71706d649ceaaa8e726439f4051dc3f03b7d4ceb26",
    "prior": "sha256:b3cc45ea856a52a4eb8091bb2b6d1199c49b55fd86e178c2fe72e2d5484b723f",
    "refreshed": "sha256:b15055a92f0c0a5d79cd110b0632ab6a54bfec10373d1e1be0e2d01bc95b255a",
    "removed": {},
    "source_only": {}
}
_PACKAGE_HARNESS_SCOPE_TRANSITIONS = (
    _PACKAGE_HARNESS_MODEL_HARDWARE_LINUX_TRANSITION,
    _PACKAGE_HARNESS_GATE_WORKER_SOURCE_TRANSITION,
    _PACKAGE_HARNESS_PEER_RECOVERY_TRANSITION,
    _PACKAGE_HARNESS_FIXTURE_RECOVERY_TRANSITION,
    _PACKAGE_HARNESS_SCOPE_TRANSITION,
    _PACKAGE_HARNESS_REASONING_SCOPE_TRANSITION,
    _PACKAGE_HARNESS_REASON_OBLIGATION_TRANSITION,
    _PACKAGE_HARNESS_SOURCE_AST_REFRESH_TRANSITION,
    _PACKAGE_HARNESS_DOCUMENTED_APPLICABILITY_TRANSITION,
    _PACKAGE_HARNESS_CONSERVATIVE_APPLIES_TRANSITION,
    _PACKAGE_HARNESS_NORMALIZED_OUTPUT_TRANSITION,
    _PACKAGE_HARNESS_CONSEQUENCE_PARITY_TRANSITION,
    _PACKAGE_HARNESS_TIER_ZERO_BOUNDARY_TRANSITION,
    _PACKAGE_HARNESS_TIER_ZERO_REASON_RETENTION_TRANSITION,
    _PACKAGE_HARNESS_TIER_ZERO_RETENTION_DENOMINATOR_TRANSITION,
    _PACKAGE_HARNESS_NAMESPACE_RECONCILIATION_TIMEOUT_TRANSITION,
    _PACKAGE_HARNESS_ROOT_REASON_CAPACITY_TRANSITION,
    _PACKAGE_HARNESS_FRESH_SIM_REFUSAL_TRANSITION,
    _PACKAGE_HARNESS_WORKER_PROTOCOL_TIMEOUT_TRANSITION,
    _PACKAGE_HARNESS_MANIFEST_RETRY_LIMIT_TRANSITION,
    _PACKAGE_HARNESS_PRDEL_LARGE_ARTIFACT_TRANSITION,
    _PACKAGE_HARNESS_ADOPTED_REASON_TRANSITION,
    _PACKAGE_HARNESS_TOML_COMPATIBILITY_TRANSITION,
    _PACKAGE_HARNESS_PORCELAIN_PROVENANCE_TRANSITION,
    _PACKAGE_HARNESS_MODEL_TEST_KEY_V2_TRANSITION,
    _PACKAGE_HARNESS_NAMESPACE_PROFILE_TRANSITION,
    _PACKAGE_HARNESS_V9_TIER_ZERO_ENROLLMENT_TRANSITION,
    _PACKAGE_HARNESS_V13_SCHEMA_ACTOR_ENROLLMENT_TRANSITION,
    _PACKAGE_HARNESS_STABLE_LITERAL_SCHEMA_CALLER_TRANSITION,
    _PACKAGE_HARNESS_RETAINED_FACET_SELECTION_CALLER_TRANSITION,
    _PACKAGE_HARNESS_ORIGINAL_TRANSACTION_AUTHORITY_TRANSITION,
    _PACKAGE_HARNESS_WORKER_DELEGATION_TRANSITION,
    _PACKAGE_HARNESS_TRANSACTION_AUTHORITY_TRANSITION,
    _PACKAGE_HARNESS_RETAINED_REQUEST_TRANSITION,
    _PACKAGE_HARNESS_ORIGINAL_RETAINED_REQUEST_TRANSITION,
)


def _pre_applicability_registry_digest(
    registry: dict[str, namespace_contracts.KindContract],
) -> str:
    """Derive the one installed-registry predecessor this migration accepts.

    Applicability declarations were added to every admission obligation without
    changing the kind, inheritance, obligation, or declaration denominator.
    Projecting only those two new fields reconstructs the exact prior digest;
    accepting a caller-supplied digest or a general mismatch here would let a
    forged registry claim acquire current-contract validation.
    """

    contracts = deepcopy(namespace_contracts.registry_document(registry)["contracts"])
    for contract in contracts:
        for obligation in contract["obligations"]:
            if set(("applicability", "applicability_digest")) - set(obligation):
                raise ValueError(
                    "PACKAGE_MIGRATION_REGISTRY_PREDECESSOR_UNAVAILABLE"
                )
            obligation.pop("applicability")
            obligation.pop("applicability_digest")
    return value_digest(contracts)


def _review_projection(bindings: dict, *, classification: bool) -> dict:
    """Project semantic review bytes while excluding only evidence digests."""

    projected = {}
    for identifier, binding in sorted(bindings.items()):
        record = {
            "reason": binding.get("reason"),
            "evidence_paths": sorted(
                reference.get("path")
                for reference in binding.get("evidence", ())
                if isinstance(reference, dict)
            ),
        }
        if classification:
            record["status"] = binding.get("status")
        else:
            record["declaration"] = binding.get("declaration")
        projected[identifier] = record
    return projected


def _is_original_primary_kind(
    registry: dict[str, namespace_contracts.KindContract], kind: str
) -> bool:
    """Return whether ``kind`` is one of the original non-generic roots.

    Added consequence kinds extend ``OBJECT`` and remain owned by their
    dedicated review catalogs.  An original primary root, by contrast, is an
    explicit fact of the package row itself and therefore requires a current
    evidenced APPLIES answer instead of an indefinitely unresolved question.
    """

    return kind != "OBJECT" and registry[kind].extends is None


def _reviewed_semantic_specializations(
    row: dict,
    previous: dict,
    registry: dict[str, namespace_contracts.KindContract],
) -> list[str]:
    """Install current catalog roles and retain only coherent reviewed additions.

    Semantic ownership is an exact current-source denominator. An older row may
    carry a separately reviewed role beyond that denominator, but the label alone
    is not evidence: retaining it requires an evidenced APPLIES decision and the
    complete obligation-key denominator for that kind. This retires historical
    labels whose review was removed or never materialized without erasing a real
    independently reviewed extension.
    """

    selected = set(row["specializations"])
    classifications = previous.get("classification", {})
    obligations = previous.get("obligations", {})
    for kind in previous.get("specializations", ()):
        if kind in selected or kind not in registry:
            continue
        decision = classifications.get(kind, {})
        required = {
            obligation["id"]
            for obligation in namespace_contracts.requirements_for(registry, (kind,))
        }
        if (
            type(decision) is dict
            and decision.get("status") == "APPLIES"
            and type(decision.get("reason")) is str
            and decision["reason"].strip()
            and type(decision.get("evidence")) is list
            and bool(decision["evidence"])
            and type(obligations) is dict
            and required <= set(obligations)
        ):
            selected.add(kind)
    return sorted(selected)


def _primary_original_kind_reason(kind: str, object_reason: str) -> str:
    """Bind primary-root applicability to the exact source-owned object claim."""

    return (
        "The package object declares "
        + kind
        + " as its primary original namespace kind. Its source-owned object "
        "reason is: "
        + object_reason
        + " This direct role declaration establishes applicability only; it "
        "does not satisfy the kind's obligations or any higher polish tier."
    )


def _evidence_paths(
    evidence: object,
    *,
    expected: set[str],
    files: dict[str, str],
    permit_stale_sha: bool,
    error: str,
) -> None:
    """Require one exact path denominator; only reviewed refresh may rebind SHA."""

    if type(evidence) is not list or any(
        type(reference) is not dict
        or set(reference) != {"path", "sha256"}
        or type(reference["path"]) is not str
        or type(reference["sha256"]) is not str
        for reference in evidence
    ):
        raise ValueError(error)
    paths = [reference["path"] for reference in evidence]
    if len(paths) != len(set(paths)) or set(paths) != expected:
        raise ValueError(error)
    if not permit_stale_sha and any(
        files.get(reference["path"]) != reference["sha256"]
        for reference in evidence
    ):
        raise ValueError(error)


def _validate_current_or_pre_applicability_bridge(
    root: Path,
    document: dict,
    *,
    refresh_reviewed: bool,
    select_package_namespace_review: bool,
    install_semantic_ownership: bool,
) -> None:
    """Validate current v4/v5 input, or one exact installed-registry upgrade.

    The temporary digest substitution grants no manifest content authority. It
    only permits the full ordinary bridge validator to inspect the prior bytes
    under the current canonical installed registry. Custom extensions remain an
    explicit merge, and every object, edge, representation, and selected check
    must still satisfy the normal validator before migration can continue.
    """

    try:
        package_manifest.validate_bridge(document)
        return
    except ValueError as exc:
        if str(exc) != "NAMESPACE_REGISTRY_DIGEST_DIFFERS":
            raise

    declared = document.get("namespace")
    if type(declared) is not dict or declared.get("extensions") != []:
        raise ValueError(
            "PACKAGE_MIGRATION_CUSTOM_EXTENSIONS_REQUIRE_EXPLICIT_MERGE"
        )
    registry = namespace_contracts.namespace_registry()
    if declared.get("registry_digest") != _pre_applicability_registry_digest(
        registry
    ):
        raise ValueError("NAMESPACE_REGISTRY_DIGEST_DIFFERS")

    validation_copy = deepcopy(document)
    validation_copy["namespace"]["registry_digest"] = (
        namespace_contracts.registry_document(registry)["digest"]
    )
    package_manifest.validate_bridge(validation_copy)
    observed = namespace_discovery.discover(root)
    files = {
        row["path"]: row["sha256"]
        for row in observed.get("census", {}).get("files", ())
        if type(row) is dict
        and type(row.get("path")) is str
        and type(row.get("sha256")) is str
    }
    _validate_pre_applicability_namespace_semantics(
        root,
        document,
        registry,
        observed=observed,
        files=files,
        permit_stale_sha=refresh_reviewed,
        select_package_namespace_review=select_package_namespace_review,
        install_semantic_ownership=install_semantic_ownership,
    )


def _validate_pre_applicability_namespace_semantics(
    root: Path,
    document: dict,
    registry: dict[str, namespace_contracts.KindContract],
    *,
    observed: dict,
    files: dict[str, str],
    permit_stale_sha: bool,
    select_package_namespace_review: bool,
    install_semantic_ownership: bool,
) -> None:
    """Reject semantic row drift hidden behind the recognized old digest.

    The ordinary bridge proves typed base composition, but an additive OBJECT
    row can still change its primary refinement, accumulate a consequential
    role, or invent an obligation key without changing that base graph. Build
    the accepted identity surface from the installed retained graph, named
    source groups, semantic ownership catalog, and explicit review catalogs.
    Existing rows may remain unresolved, but a decided status must match the
    source-owned review and every carried role must have that source basis.
    """

    expected: dict[str, dict] = {}
    retained_objects = {
        item.object_id: item
        for item in tier_zero_manifest._namespace_objects(
            tier_zero_manifest.installed_object_declarations()
        )
    }
    for row in tier_zero_manifest.installed_object_declarations():
        expected[row["object_id"]] = {
            "kind": row["object_kind"],
            "specializations": set(),
            "operands": deepcopy(row["edges"]),
            "installed_spec": None,
            "retained_role": row["role"],
            "retained_payload": dict(
                retained_objects[row["object_id"]].payload
            ),
        }

    named: dict[str, dict] = {}
    for path, (object_id, kind, specializations) in _NAMED.items():
        candidate = {
            "kind": kind,
            "specializations": set(specializations),
            "operands": {},
            "installed_spec": None,
            "named_paths": {path},
        }
        prior = named.get(object_id)
        if prior is None:
            named[object_id] = candidate
            continue
        prior_paths = prior["named_paths"]
        candidate_paths = candidate.pop("named_paths")
        prior_shape = {
            key: value for key, value in prior.items() if key != "named_paths"
        }
        if prior_shape != candidate:
            raise ValueError("PACKAGE_MIGRATION_NAMED_CATALOG_CONFLICT")
        prior_paths.update(candidate_paths)
    expected.update(named)

    specs = {
        spec.object_id: spec
        for spec in package_semantic_ownership.SEMANTIC_OWNERSHIP_SPECS
    }
    rows = document["namespace"]["objects"]
    rows_by_id = {row["object_id"]: row for row in rows}
    named_ids = set(named)
    installed_specs: dict[str, object] = {}
    for object_id, spec in specs.items():
        row = rows_by_id.get(object_id)
        installed = object_id not in named_ids and row is not None
        if object_id in named_ids and row is not None:
            installed = (
                row.get("kind") == spec.primary_kind
                and set(spec.specializations)
                <= set(row.get("specializations", ()))
            )
        if object_id in retained_objects:
            installed = _reviewed_retained_owner_scope_installed(rows, spec, namespace_document=document, files=files)
        if not installed:
            continue
        installed_specs[object_id] = spec
        expected[object_id] = {
            "kind": spec.primary_kind,
            "specializations": set(spec.specializations),
            "operands": (deepcopy(row["operands"]) if object_id == "vstd-package-graph" else {role: list(targets) for role, targets in spec.operands}),
            "installed_spec": spec,
        }

    by_kind = {
        row["object_kind"]: row["object_id"]
        for row in tier_zero_manifest.installed_object_declarations()
    }
    installed_semantic_owners = _semantic_owner_index(
        tuple(installed_specs.values())
    )
    pending_specs = {
        object_id: spec
        for object_id, spec in specs.items()
        if object_id not in installed_specs
    }
    if install_semantic_ownership:
        validated_specs = {
            spec.object_id: spec
            for spec in package_semantic_ownership.validate_catalog(root, namespace_document=document)
        }
        if validated_specs != specs:
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_SEMANTIC_CATALOG_DIFFERS"
            )
        routing_specs = specs
    else:
        routing_specs = installed_specs
    semantic_owners = _semantic_owner_index(tuple(routing_specs.values()))
    legacy_pending_paths: dict[str, set[str]] = {}
    if install_semantic_ownership:
        for spec in pending_specs.values():
            for path in spec.owned_paths:
                legacy_owner = _owner_for_path(
                    path,
                    by_kind,
                    installed_semantic_owners if installed_specs else None,
                )
                legacy_pending_paths.setdefault(legacy_owner, set()).add(path)
    expected_owner_paths = {object_id: set() for object_id in expected}
    observed_surface_paths: dict[str, str] = {}
    for surface in observed.get("surfaces", ()):
        if (
            type(surface) is not dict
            or type(surface.get("path")) is not str
            or type(surface.get("surface_id")) is not str
        ):
            raise ValueError("PACKAGE_MIGRATION_DISCOVERED_SURFACE_INVALID")
        path = surface["path"]
        surface_id = surface["surface_id"]
        observed_surface_paths[surface_id] = path
        owner = _owner_for_path(
            path,
            by_kind,
            semantic_owners if installed_specs else None,
        )
        expected_owner_paths.setdefault(owner, set()).add(path)

    reviews: dict[str, dict] = {}
    review_owners: dict[str, object] = {}
    for review_module in _PACKAGE_REVIEW_MODULES:
        for object_id, review in review_module.review_document().items():
            if object_id in reviews:
                raise ValueError("PACKAGE_MIGRATION_REVIEW_CATALOG_OVERLAP")
            reviews[object_id] = review
            review_owners[object_id] = review_module

    # The source-semantic profile is the explicit lifecycle marker for a
    # repository whose complete source-owned semantic ownership catalog has
    # already been installed.  Neither a row count nor one reviewed decision
    # is sufficient: both are attacker-controlled predecessor data.  Require
    # the exact current catalog and the structurally bound GRAPH adapter before
    # treating UNRESOLVED as a forbidden rollback rather than a pristine
    # bootstrap state.
    catalog_ids = set(specs)
    full_semantic_catalog = bool(catalog_ids) and set(installed_specs) == catalog_ids
    if full_semantic_catalog and not install_semantic_ownership:
        validated_specs = {
            spec.object_id: spec
            for spec in package_semantic_ownership.validate_catalog(root, namespace_document=document)
        }
        if validated_specs != specs:
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_SEMANTIC_CATALOG_DIFFERS"
            )

    def carries_exact_predecessor_paths(
        object_id: str, carried: set[str], required: set[str]
    ) -> bool:
        """Accept only current routing or its exact pre-install fallback."""

        legacy = legacy_pending_paths.get(object_id, set())
        return required <= carried <= required | legacy

    package_graph_id = by_kind["GRAPH"]
    package_graph = rows_by_id[package_graph_id]
    graph_payload = package_graph.get("payload")
    graph_claims_mature_profile = (
        type(graph_payload) is dict
        and "source_semantic_profile" in graph_payload
    )
    mature_review_lifecycle = full_semantic_catalog and graph_claims_mature_profile
    if mature_review_lifecycle:
        try:
            _validate_package_graph_adapter_basis(
                document["namespace"],
                registry,
                package_graph_id,
                document.get("representation_updates", []),
                files,
                permit_stale_sha=permit_stale_sha,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_LIFECYCLE_GRAPH_DIFFERS"
            ) from exc

    for object_id, row in rows_by_id.items():
        shape = expected.get(object_id)
        if shape is None:
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_OBJECT_ID_UNRECOGNIZED:"
                + object_id
            )
        if row["kind"] != shape["kind"]:
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_PRIMARY_KIND_DIFFERS:"
                + object_id
            )

        spec = shape["installed_spec"]
        surfaces = row.get("surfaces")
        if (
            type(surfaces) is not list
            or len(surfaces) != len(set(surfaces))
            or any(type(surface) is not str for surface in surfaces)
        ):
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_SURFACES_DIFFER:" + object_id
            )
        carried_surface_paths: set[str] = set()
        for surface in surfaces:
            path = observed_surface_paths.get(surface)
            if path is None:
                if surface.startswith("file:"):
                    path = surface.removeprefix("file:")
                elif ":" in surface:
                    path = surface.split(":", 2)[1]
            if not path:
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_SURFACES_DIFFER:" + object_id
                )
            carried_surface_paths.add(path)
        if spec is not None:
            if object_id == "vstd-harness":
                _protected_harness_compiler_row(document, files, spec)
            elif object_id == "vstd-package-graph":
                _protected_graph_compiler_row(document, files, spec)
            else:
                current_payload = {"representation_role": spec.representation_role}
                prior_role = _PRE_APPLICABILITY_REPRESENTATION_ROLES.get(object_id)
                prior_payload = (
                    {"representation_role": prior_role}
                    if prior_role is not None
                    else None
                )
                if row.get("payload") not in (current_payload, prior_payload):
                    raise ValueError(
                        "PACKAGE_MIGRATION_PREDECESSOR_PAYLOAD_DIFFERS:" + object_id
                    )
            expected_reason = (
                spec.necessity_reason + " Boundary: " + spec.consequence_boundary
            )
            if row.get("reason") != expected_reason:
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_OBJECT_REASON_DIFFERS:"
                    + object_id
                )
            current_paths = set(spec.owned_paths)
            prior_paths = current_paths - set(
                _PRE_APPLICABILITY_MISSING_OWNED_PATHS.get(object_id, ())
            )
            if not any(
                carries_exact_predecessor_paths(
                    object_id, carried_surface_paths, expected_paths
                )
                for expected_paths in (current_paths, prior_paths)
            ):
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_SURFACES_DIFFER:" + object_id
                )
        elif "named_paths" in shape:
            expected_paths = expected_owner_paths.get(object_id, set())
            if not carries_exact_predecessor_paths(
                object_id, carried_surface_paths, expected_paths
            ):
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_SURFACES_DIFFER:" + object_id
                )
            named_paths = sorted(shape["named_paths"])
            expected_payload = {
                "representation_role": "Exact source group: "
                + ", ".join(named_paths)
            }
            expected_reason = (
                "The exact source group has an explicit "
                + shape["kind"]
                + " boundary."
            )
            _select_named_metadata_transition(
                object_id,
                row,
                current_payload=expected_payload,
                current_reason=expected_reason,
                refresh_reviewed=permit_stale_sha,
                select_package_namespace_review=select_package_namespace_review,
            )
        else:
            expected_paths = expected_owner_paths.get(object_id, set())
            if not carries_exact_predecessor_paths(
                object_id, carried_surface_paths, expected_paths
            ):
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_SURFACES_DIFFER:" + object_id
                )
            retained_payload = shape["retained_payload"]
            payload = row.get("payload")
            if shape["kind"] == "GRAPH" and payload != retained_payload:
                try:
                    _validate_package_graph_adapter_basis(
                        document["namespace"],
                        registry,
                        object_id,
                        document.get("representation_updates", []),
                        files,
                        permit_stale_sha=permit_stale_sha,
                    )
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError(
                        "PACKAGE_MIGRATION_PREDECESSOR_PAYLOAD_DIFFERS:"
                        + object_id
                    ) from exc
            elif shape["kind"] == "HARNESS":
                if (
                    type(payload) is not dict
                    or payload.get("representation_role")
                    != retained_payload["representation_role"]
                    or set(payload)
                    - {"representation_role", "direct_launch_denominator"}
                ):
                    raise ValueError(
                        "PACKAGE_MIGRATION_PREDECESSOR_PAYLOAD_DIFFERS:"
                        + object_id
                    )
                try:
                    package_harness_applicability.declarations_from_manifest_owner(
                        row
                    )
                except ValueError as exc:
                    raise ValueError(
                        "PACKAGE_MIGRATION_PREDECESSOR_PAYLOAD_DIFFERS:"
                        + object_id
                    ) from exc
            elif object_id == "vstd-token" and payload != retained_payload:
                from verifier.runtime import token_asset_execution

                specimen_path = token_asset_execution.PACKAGE_SPECIMEN_PATH
                if (specimen_path not in carried_surface_paths
                        or files.get(specimen_path) != token_asset_execution.PACKAGE_SPECIMEN_SHA256
                        or payload != token_asset_execution.read_package_specimen(root).payload):
                    raise ValueError("PACKAGE_MIGRATION_TOKEN_SPECIMEN_DIFFERS")
            elif payload != retained_payload:
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_PAYLOAD_DIFFERS:" + object_id
                )
            if row.get("reason") != (
                "Retained package role: "
                + shape["retained_role"]
                + ". Source ownership enumerates its representation; "
                "operational truth remains a higher-tier question."
            ):
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_OBJECT_REASON_DIFFERS:"
                    + object_id
                )

        review = reviews.get(object_id, {})
        expected_decisions = {
            kind: {
                "status": decision["status"],
                "reason": decision["reason"],
                "evidence_paths": set(decision["evidence_paths"]),
            }
            for kind, decision in reviews.get(object_id, {}).get(
                "classification", {}
            ).items()
        }
        primary_kind = shape["kind"]
        if _is_original_primary_kind(registry, primary_kind):
            expected_decisions[primary_kind] = {
                "status": "APPLIES",
                "reason": _primary_original_kind_reason(
                    primary_kind, row["reason"]
                ),
                # Validate against the predecessor's exact accepted ownership
                # denominator. During an explicit semantic-owner install this
                # may be the finite pre-install path set; its surfaces were
                # already checked above against the only permitted transition.
                "evidence_paths": set(carried_surface_paths),
            }
        if spec is not None:
            for decision in spec.root_role_decisions:
                expected_decisions[decision.kind] = {
                    "status": decision.status,
                    "reason": decision.reason,
                    "evidence_paths": set(spec.owned_paths),
                }
        classification = row["classification"]
        compact_decision_ids = set(expected_decisions)
        full_decision_ids = set(registry) - {"OBJECT"}
        classification_ids = set(classification)
        if classification_ids == full_decision_ids:
            for kind in full_decision_ids - compact_decision_ids:
                expected_decisions[kind] = {
                    "status": "UNRESOLVED",
                    "reason": (
                        "Migration retains this applicability question. Static "
                        "ownership alone cannot refute a " + kind + " role."
                    ),
                    "evidence_paths": set(),
                }
        elif classification_ids != compact_decision_ids:
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_CLASSIFICATION_IDENTITIES_DIFFER:"
                + object_id
            )

        recognized_classification = (
            value_digest(
                _review_projection(classification, classification=True)
            )
            == _PRE_APPLICABILITY_CLASSIFICATION_PROJECTIONS.get(object_id)
        )
        expected_specializations = set(shape["specializations"])
        for kind, decision in classification.items():
            status = decision["status"]
            expected_decision = expected_decisions[kind]
            if status == "UNRESOLVED":
                # Once both mature lifecycle anchors are present, the current
                # profile is evidence for maturity, not authority over which
                # reviews exist.  The source-owned review catalog supplies
                # that denominator so deleting and resealing one profile
                # binding cannot turn a reviewed answer back into bootstrap.
                if (
                    mature_review_lifecycle
                    and expected_decision["status"] != "UNRESOLVED"
                ):
                    raise ValueError(
                        "PACKAGE_MIGRATION_PREDECESSOR_CLASSIFICATION_DIFFERS:"
                        + object_id
                        + ":"
                        + kind
                    )
                expected_unresolved_reason = (
                    "Migration retains this applicability question. Static "
                    "ownership alone cannot refute a " + kind + " role."
                )
                if decision.get("reason") not in {
                    expected_unresolved_reason,
                    _compiled_classification_reason(
                        "UNRESOLVED", expected_unresolved_reason
                    ),
                }:
                    raise ValueError(
                        "PACKAGE_MIGRATION_PREDECESSOR_CLASSIFICATION_DIFFERS:"
                        + object_id
                        + ":"
                        + kind
                    )
                _evidence_paths(
                    decision.get("evidence"),
                    expected=set(),
                    files=files,
                    permit_stale_sha=permit_stale_sha,
                    error=(
                        "PACKAGE_MIGRATION_PREDECESSOR_"
                        "CLASSIFICATION_EVIDENCE_PATHS_DIFFER:"
                        + object_id
                        + ":"
                        + kind
                    ),
                )
                continue
            if not recognized_classification and (
                status != expected_decision["status"]
                or decision.get("reason")
                not in {
                    expected_decision["reason"],
                    _compiled_classification_reason(
                        expected_decision["status"],
                        expected_decision["reason"],
                    ),
                }
            ):
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_CLASSIFICATION_DIFFERS:"
                    + object_id
                    + ":"
                    + kind
                )
            evidence_paths = expected_decision["evidence_paths"]
            if recognized_classification:
                evidence_paths = {
                    reference["path"]
                    for reference in decision.get("evidence", ())
                    if isinstance(reference, dict) and "path" in reference
                }
            elif spec is not None:
                evidence_paths -= set(
                    _PRE_APPLICABILITY_MISSING_OWNED_PATHS.get(object_id, ())
                )
            else:
                evidence_paths &= carried_surface_paths
            _evidence_paths(
                decision.get("evidence"),
                expected=evidence_paths,
                files=files,
                permit_stale_sha=permit_stale_sha,
                error=(
                    "PACKAGE_MIGRATION_PREDECESSOR_"
                    "CLASSIFICATION_EVIDENCE_PATHS_DIFFER:"
                    + object_id
                    + ":"
                    + kind
                ),
            )
            # Root-role decisions may name another legacy base kind (for
            # example DATA carrying a RECEIPT consequence). Base kinds are
            # classifications, not refinement labels; only registered
            # extensions can appear in ``specializations``.
            if (
                status == "APPLIES"
                and kind != row["kind"]
                and registry[kind].extends is not None
            ):
                expected_specializations.add(kind)
        expected_specializations.discard(row["kind"])
        if set(row["specializations"]) != expected_specializations:
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_SPECIALIZATIONS_DIFFER:"
                + object_id
            )
        if object_id != "vstd-package-graph" and row["operands"] != shape["operands"]:
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_OPERANDS_DIFFER:" + object_id
            )

        obligations = {
            item["id"]: set(item["declaration_fields"])
            for item in namespace_contracts.requirements_for(
                registry, {row["kind"], *row["specializations"]}
            )
        }
        if set(row["obligations"]) != set(obligations):
            raise ValueError(
                "PACKAGE_MIGRATION_PREDECESSOR_OBLIGATION_IDENTITIES_DIFFER:"
                + object_id
            )
        recognized_obligations = (
            value_digest(
                _review_projection(row["obligations"], classification=False)
            )
            == _PRE_APPLICABILITY_OBLIGATION_PROJECTIONS.get(object_id)
        )
        declarations = review.get("declarations", {})
        review_owner = review_owners.get(object_id)
        for obligation_id, binding in row["obligations"].items():
            if set(binding.get("declaration", {})) != obligations[obligation_id]:
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_DECLARATION_FIELDS_DIFFER:"
                    + object_id
                    + ":"
                    + obligation_id
                )
            expected_declaration = declarations.get(obligation_id)
            populated = bool(binding.get("reason", "").strip()) or any(
                type(value) is str and bool(value.strip())
                for value in binding.get("declaration", {}).values()
            )
            if expected_declaration is None:
                if populated:
                    raise ValueError(
                        "PACKAGE_MIGRATION_PREDECESSOR_DECLARATION_VALUES_DIFFER:"
                        + object_id
                        + ":"
                        + obligation_id
                    )
                _evidence_paths(
                    binding.get("evidence"),
                    expected=set(),
                    files=files,
                    permit_stale_sha=permit_stale_sha,
                    error=(
                        "PACKAGE_MIGRATION_PREDECESSOR_"
                        "OBLIGATION_EVIDENCE_PATHS_DIFFER:"
                        + object_id
                        + ":"
                        + obligation_id
                    ),
                )
                continue
            kind = obligation_id.split("-", 1)[0]
            expected_decision = expected_decisions[kind]
            if obligation_id in reviewed_declarations(object_id):
                expected_reason = (
                    "The owned implementation requires this explicit boundary; "
                    "the declaration does not claim execution correctness."
                )
            else:
                expected_reason = expected_decision["reason"] + (
                    _PACKAGE_REVIEW_OBLIGATION_SUFFIXES[review_owner]
                )
            if not recognized_obligations and binding.get("reason") != expected_reason:
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_OBLIGATION_REASON_DIFFERS:"
                    + object_id
                    + ":"
                    + obligation_id
                )
            if (
                not recognized_obligations
                and binding.get("declaration") != expected_declaration
            ):
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_DECLARATION_VALUES_DIFFER:"
                    + object_id
                    + ":"
                    + obligation_id
                )
            evidence_paths = set(expected_decision["evidence_paths"])
            if recognized_obligations:
                evidence_paths = {
                    reference["path"]
                    for reference in binding.get("evidence", ())
                    if isinstance(reference, dict) and "path" in reference
                }
            elif spec is not None:
                evidence_paths -= set(
                    _PRE_APPLICABILITY_MISSING_OWNED_PATHS.get(object_id, ())
                )
            else:
                evidence_paths &= carried_surface_paths
            _evidence_paths(
                binding.get("evidence"),
                expected=evidence_paths,
                files=files,
                permit_stale_sha=permit_stale_sha,
                error=(
                    "PACKAGE_MIGRATION_PREDECESSOR_"
                    "OBLIGATION_EVIDENCE_PATHS_DIFFER:"
                    + object_id
                    + ":"
                    + obligation_id
                ),
            )

def _pre_applicability_tier_zero_profile_digest(profile: dict) -> str:
    """Derive the exact nine-obligation profile before applicability fields."""

    body = {key: deepcopy(value) for key, value in profile.items()
            if key != "profile_digest"}
    for obligation in body["obligations"]:
        if set(("applicability", "applicability_digest")) - set(obligation):
            raise ValueError("PACKAGE_MIGRATION_PROFILE_PREDECESSOR_UNAVAILABLE")
        obligation.pop("applicability")
        obligation.pop("applicability_digest")
    return value_digest(body)


# The MODEL-3.2 proposition now names the process backend that its HARDWARE
# operand declares (a Windows Job Object or a Linux address-space limit), and
# its scope drops the Windows qualifier.  That one route's proposition digest
# and scope are the only family-cell change: slot and route counts and route
# identities are unchanged.  Bind this exact predecessor and successor; any
# other denominator change still refuses.
_TIER_ZERO_OBLIGATION_DENOMINATOR_TRANSITIONS = (
    {
        "prior": {
            "route_count": 408,
            "route_identity_digest": "sha256:2c100177a41b4968b5e26d0b636fc4dcc99cc68564ce72e32782562f83bf3335",
            "semantic_version": "verifier-current-object-obligations-1",
            "slot_count": 234,
            "slot_digest": "sha256:1567402834fe4b4c395d81e6291d2d91b54065127c9cb74c722b2bc42238ea8e",
        },
        "successor": {
            "route_count": 408,
            "route_identity_digest": "sha256:2c100177a41b4968b5e26d0b636fc4dcc99cc68564ce72e32782562f83bf3335",
            "semantic_version": "verifier-current-object-obligations-1",
            "slot_count": 234,
            "slot_digest": "sha256:4ed25df8c43df7694d6337076d20e4ed46797f66a2281c773cd5ee8ae4232037",
        },
    },
)


def _upgrade_reviewed_obligation_denominator(retained: dict) -> dict | None:
    """Advance only an exact reviewed Tier-zero denominator predecessor."""

    installed = tier_zero_manifest.installed_obligation_denominator()
    for transition in _TIER_ZERO_OBLIGATION_DENOMINATOR_TRANSITIONS:
        if (retained.get("obligation_denominator") == transition["prior"]
                and installed == transition["successor"]):
            upgraded = deepcopy(retained)
            upgraded["obligation_denominator"] = deepcopy(transition["successor"])
            return upgraded
    return None


def _is_reviewed_obligation_denominator_transition(prior: dict, successor: dict) -> bool:
    """Recognize the retained contract advancing exactly one reviewed denominator."""

    if type(prior) is not dict or type(successor) is not dict:
        return False
    installed = tier_zero_manifest.installed_obligation_denominator()
    return any(
        prior.get("obligation_denominator") == transition["prior"]
        and successor.get("obligation_denominator") == transition["successor"]
        and installed == transition["successor"]
        and {key: value for key, value in prior.items() if key != "obligation_denominator"}
        == {key: value for key, value in successor.items() if key != "obligation_denominator"}
        for transition in _TIER_ZERO_OBLIGATION_DENOMINATOR_TRANSITIONS
    )


def _validate_current_or_pre_applicability_profile(
    retained: dict,
    *,
    expected_repository: str,
    expected_revision: str,
) -> dict:
    """Validate Tier zero or upgrade only its exact applicability predecessor."""

    try:
        tier_zero_manifest.validate_manifest(
            retained,
            expected_repository=expected_repository,
            expected_revision=expected_revision,
        )
        return retained
    except tier_zero_manifest.TierZeroManifestError as exc:
        if str(exc) == "TIER_ZERO_OBLIGATION_DENOMINATOR_DIFFERS":
            upgraded = _upgrade_reviewed_obligation_denominator(retained)
            if upgraded is None:
                raise
            return _validate_current_or_pre_applicability_profile(
                upgraded,
                expected_repository=expected_repository,
                expected_revision=expected_revision,
            )
        if str(exc) != "TIER_ZERO_MANIFEST_PROFILE_DIFFERS":
            raise

    profile = tier_zero_profile.installed_tier_zero_profile()
    if retained.get("profile_digest") != _pre_applicability_tier_zero_profile_digest(
        profile
    ):
        raise tier_zero_manifest.TierZeroManifestError(
            "TIER_ZERO_MANIFEST_PROFILE_DIFFERS"
        )
    upgraded = deepcopy(retained)
    upgraded["profile_digest"] = profile["profile_digest"]
    tier_zero_manifest.validate_manifest(
        upgraded,
        expected_repository=expected_repository,
        expected_revision=expected_revision,
    )
    return upgraded


def _pre_verifier_core_harness_objects() -> list[dict[str, Any]]:
    """Return the one retained graph predecessor before the core HARNESS edge."""

    rows = deepcopy(tier_zero_manifest.installed_object_declarations())
    matches = [
        row for row in rows if row.get("object_id") == "verifier-core-self"
    ]
    if len(matches) != 1 or matches[0].get("edges") != {
        "harness": ["vstd-harness"]
    }:
        raise RuntimeError("PACKAGE_MIGRATION_CORE_HARNESS_TEMPLATE_DIFFERS")
    matches[0]["edges"] = {}
    return rows


def _is_exact_verifier_core_harness_retained_transition(
    before: object,
    after: object,
) -> bool:
    """Recognize only the additive retained edge selected by the installed graph."""

    if type(before) is not dict or type(after) is not dict:
        return False
    prior = deepcopy(before)
    current = deepcopy(after)
    if (
        prior.get("objects") != _pre_verifier_core_harness_objects()
        or current.get("objects")
        != tier_zero_manifest.installed_object_declarations()
    ):
        return False
    prior["objects"] = deepcopy(current["objects"])
    return prior == current


def _upgrade_current_or_pre_verifier_core_harness_binding(
    document: dict,
) -> dict:
    """Upgrade one exact admitted predecessor to the governing HARNESS edge.

    Both the retained graph and its namespace projection are validated before
    the sole additive mutation.  Any near miss is left untouched so the normal
    current validators reject it at its original boundary.
    """

    retained = package_manifest.retained_contract(document)
    current_objects = tier_zero_manifest.installed_object_declarations()
    if retained.get("objects") == current_objects:
        return document
    predecessor = _pre_verifier_core_harness_objects()
    if retained.get("objects") != predecessor:
        return document
    repository = retained.get("repository")
    if type(repository) is not dict:
        return document
    tier_zero_manifest.validate_manifest(
        retained,
        expected_repository=repository.get("remote"),
        expected_revision=repository.get("revision"),
        _installed_objects=predecessor,
    )
    package_manifest.validate_bridge(document)

    upgraded = deepcopy(document)
    retained_matches = [
        row
        for row in upgraded.get("objects", ())
        if type(row) is dict and row.get("object_id") == "verifier-core-self"
    ]
    namespace_matches = [
        row
        for row in upgraded.get("namespace", {}).get("objects", ())
        if type(row) is dict and row.get("object_id") == "verifier-core-self"
    ]
    if (
        len(retained_matches) != 1
        or retained_matches[0].get("edges") != {}
        or len(namespace_matches) != 1
        or namespace_matches[0].get("operands") != {}
    ):
        raise ValueError("PACKAGE_MIGRATION_CORE_HARNESS_PREDECESSOR_DIFFERS")
    binding = {"harness": ["vstd-harness"]}
    retained_matches[0]["edges"] = deepcopy(binding)
    namespace_matches[0]["operands"] = deepcopy(binding)
    return upgraded


def _source_refresh_status_bytes(raw: bytes) -> bytes:
    """Omit only ordinary unstaged content edits of transaction outputs.

    Git porcelain v2 uses NUL-separated records and a second opaque pathname
    after rename/copy records. Every other byte remains part of the coordinate.
    Staging, deletion, modes, types, conflicts and renames are not excluded.
    Transaction outputs are the manifest target and the proposed-marker-lineage
    instance evidence regenerated over the published collection.
    """
    if type(raw) is not bytes or len(raw) > self_polish_estate.MAX_GIT_OUTPUT_BYTES:
        raise self_polish_estate.EstateError("GIT_STATUS_INVALID")
    retained = bytearray()
    cursor = 0
    omitted = False
    while cursor < len(raw):
        end = raw.find(b"\0", cursor)
        if end < 0 or end == cursor:
            raise self_polish_estate.EstateError("GIT_STATUS_INVALID")
        record = raw[cursor:end]
        following = end + 1
        if record.startswith(b"2 "):
            # A rename's original path may itself look like a status record.
            original_end = raw.find(b"\0", following)
            if original_end <= following:
                raise self_polish_estate.EstateError("GIT_STATUS_INVALID")
            retained.extend(raw[cursor:original_end + 1])
            cursor = original_end + 1
            continue
        fields = record.split(b" ", 8) if record.startswith(b"1 ") else []
        is_target = (
            len(fields) == 9
            and fields[8] == tier_zero_manifest.REFRESH_OUTPUT_TARGET.encode("ascii")
        )
        is_evidence_output = (
            len(fields) == 9
            and fields[8].startswith(
                tier_zero_manifest.REFRESH_OUTPUT_EVIDENCE_PREFIX.encode("ascii")
            )
        )
        target_content_only = (
            (is_target or is_evidence_output)
            and fields[1] == b".M" and fields[2] == b"N..."
            and fields[3] == fields[4] == fields[5]
            and fields[3] in {b"100644", b"100755"}
            and fields[6] == fields[7]
            and re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", fields[6]) is not None
            and fields[6].strip(b"0") != b""
        )
        if target_content_only:
            if is_target:
                if omitted:
                    raise self_polish_estate.EstateError("GIT_STATUS_INVALID")
                omitted = True
        else:
            retained.extend(raw[cursor:following])
        cursor = following
    return bytes(retained)


def source_refresh_coordinate(root: Path) -> tuple[str, dict]:
    """Bind the source a refresh reads, excluding exactly what a refresh writes.

    The transaction outputs (the manifest and the proposed marker-lineage
    evidence) are outside the coordinate in every form they take: their working
    bytes, their Git status records and their Git index records.  The Git
    commit id is outside it too.  A coordinate that bound any of these would
    be stale at the commit that contains the refreshed state, so no committed
    revision could be current.  Every other tracked or untracked source byte,
    index record and status record is bound.
    """

    live_coordinate = tier_zero_manifest.source_content_coordinate(root)
    census = self_polish_estate.capture_candidate_source_census(
        root, allow_untracked_only=True
    )
    status_raw = self_polish_estate._run_git(
        root, "status", "--porcelain=v2", "-z", "--untracked-files=all"
    )
    if bytes_digest(status_raw) != census.get("git_status_digest"):
        raise self_polish_estate.EstateError("GIT_STATUS_MOVED_DURING_REFRESH")
    index_digest = tier_zero_manifest.source_index_digest(root)
    if tier_zero_manifest.source_content_coordinate(root) != live_coordinate:
        raise self_polish_estate.EstateError("GIT_COORDINATE_INVALID")
    body = {
        "schema_version": census.get("schema_version"),
        "selection": census.get("selection"),
        "source_content_coordinate": live_coordinate,
        "git_index_digest": index_digest,
        "git_status_digest": bytes_digest(_source_refresh_status_bytes(status_raw)),
        "files": [
            row for row in census.get("files", [])
            if not tier_zero_manifest.is_refresh_output_path(str(row.get("path", "")))
        ],
        "ignored_scan": census.get("ignored_scan"),
    }
    return value_digest(body), body


SOURCE_SEMANTIC_PROFILE_SCHEMA = "verifier-source-semantic-review-profile-1"


def source_semantic_identity(root: Path, path: str) -> dict[str, str]:
    """Return a dependency-free semantic identity for one reviewed source.

    Python's location-free abstract syntax tree permits comment, whitespace and
    line-movement refreshes. Other source types remain byte-exact until their
    language extension provides an equally bounded parser.
    """

    candidate = (root / path).resolve(strict=True)
    if root != candidate and root not in candidate.parents:
        raise ValueError("PACKAGE_SOURCE_SEMANTIC_PATH_ESCAPES_ROOT")
    raw = candidate.read_bytes()
    if candidate.suffix in {".py", ".pyi"}:
        try:
            tree = ast.parse(raw.decode("utf-8"), filename=path)
        except (SyntaxError, UnicodeError) as exc:
            raise ValueError(
                "PACKAGE_SOURCE_SEMANTIC_PYTHON_INVALID:" + path
            ) from exc
        semantic_kind = "python-location-free-ast"
        semantic_raw = package_harness_applicability.location_free_python_ast_bytes(tree)
    else:
        semantic_kind = "byte-exact"
        semantic_raw = raw
    return {
        "source_sha256": bytes_digest(raw),
        "semantic_kind": semantic_kind,
        "semantic_sha256": bytes_digest(semantic_raw),
    }


_PARALLEL_SEMANTIC_PROFILE_THRESHOLD = 128
_MAX_SEMANTIC_PROFILE_WORKERS = 8


def _semantic_profile_identity_task(
    task: tuple[str, str],
) -> tuple[str, dict[str, str]]:
    root, path = task
    return path, source_semantic_identity(Path(root), path)


def _semantic_profile_identities(
    root: Path, paths: list[str],
) -> dict[str, dict[str, str]]:
    tasks = [(str(root), path) for path in paths]
    workers = min(
        _MAX_SEMANTIC_PROFILE_WORKERS,
        os.cpu_count() or 1,
        len(tasks),
    )
    if len(tasks) < _PARALLEL_SEMANTIC_PROFILE_THRESHOLD or workers == 1:
        return dict(_semantic_profile_identity_task(task) for task in tasks)
    with ProcessPoolExecutor(
        max_workers=workers,
        mp_context=multiprocessing.get_context("spawn"),
    ) as executor:
        return dict(
            executor.map(_semantic_profile_identity_task, tasks, chunksize=4)
        )


def source_semantic_profile(root: Path, rows: dict[str, dict]) -> dict:
    """Bind reviewed answers to exact path semantics and affected questions."""

    bindings: dict[str, dict[str, dict[str, set[str]]]] = {}
    for object_id, row in rows.items():
        for kind, decision in row.get("classification", {}).items():
            if decision.get("status") == "UNRESOLVED":
                continue
            for evidence in decision.get("evidence", []):
                path = evidence.get("path")
                if type(path) is not str:
                    continue
                object_binding = bindings.setdefault(path, {}).setdefault(
                    object_id, {"classifications": set(), "obligations": set()}
                )
                object_binding["classifications"].add(kind)
        for obligation_id, obligation in row.get("obligations", {}).items():
            complete = bool(obligation.get("reason", "").strip()) or any(
                type(value) is str and bool(value.strip())
                for value in obligation.get("declaration", {}).values()
            )
            if not complete:
                continue
            for evidence in obligation.get("evidence", []):
                path = evidence.get("path")
                if type(path) is not str:
                    continue
                object_binding = bindings.setdefault(path, {}).setdefault(
                    object_id, {"classifications": set(), "obligations": set()}
                )
                object_binding["obligations"].add(obligation_id)

    selected_paths = sorted(bindings)
    identities = _semantic_profile_identities(root, selected_paths)
    expanded_paths = []
    for path, object_bindings in sorted(bindings.items()):
        expanded_paths.append({
            "path": path,
            **identities[path],
            "bindings": [
                {
                    "object_id": object_id,
                    "classifications": sorted(binding["classifications"]),
                    "obligations": sorted(binding["obligations"]),
                }
                for object_id, binding in sorted(object_bindings.items())
            ],
        })
    binding_sets_by_digest = {
        value_digest(row["bindings"]): canonical_bytes(row["bindings"]).decode("utf-8")
        for row in expanded_paths
    }
    binding_set_digests = sorted(binding_sets_by_digest)
    binding_set_indexes = {
        digest: index for index, digest in enumerate(binding_set_digests)
    }
    records = [
        "\t".join((
            row["path"],
            row["semantic_kind"],
            row["semantic_sha256"],
            str(binding_set_indexes[value_digest(row["bindings"])]),
        ))
        for row in expanded_paths
    ]
    body = {
        "schema_version": SOURCE_SEMANTIC_PROFILE_SCHEMA,
        "reason": (
            "Reviewed applicability and obligation answers may be rebound "
            "automatically only when their evidence retains the same bounded "
            "semantics; non-Python languages remain byte-exact until a selected "
            "language parser proves a narrower equivalence."
        ),
        "binding_sets": [binding_sets_by_digest[digest]
                         for digest in binding_set_digests],
        "records": records,
    }
    baseline = {**body, "digest": value_digest(body)}
    graph = rows.get("vstd-package-graph")
    if type(graph) is dict and type(graph.get("payload")) is dict:
        return pending_carry.complete_profile_for_payload(graph["payload"], baseline)
    return baseline


def _package_review_refresh_catalog() -> dict[str, dict[str, frozenset[str]]]:
    """Return the exact binding keys owned by the complete selected review set.

    ``--refresh-reviewed`` may replace only these catalog-owned answers before
    the same review modules re-evaluate current source.  Other roles, receipts,
    execution selections, and independently authored bindings remain untouched.
    """

    registry = namespace_contracts.namespace_registry()
    own_obligations = {
        kind: frozenset(
            obligation["id"]
            for obligation in namespace_contracts.requirements_for(registry, {kind})
            if obligation["kind"] == kind
        )
        for kind in registry
    }
    catalog: dict[str, dict[str, frozenset[str]]] = {}
    for module in _PACKAGE_REVIEW_MODULES:
        document = module.review_document()
        if type(document) is not dict:
            raise ValueError("PACKAGE_MIGRATION_REVIEW_CATALOG_INVALID")
        for object_id, review in document.items():
            if object_id in catalog or type(review) is not dict:
                raise ValueError("PACKAGE_MIGRATION_REVIEW_CATALOG_OVERLAP")
            classification = review.get("classification")
            declarations = review.get("declarations")
            if type(classification) is not dict or type(declarations) is not dict:
                raise ValueError("PACKAGE_MIGRATION_REVIEW_CATALOG_INVALID")
            # Refresh owns the complete answer for every reviewed kind, not
            # merely declarations emitted by APPLIES rows.  If a current
            # source review refutes a formerly applicable kind, its prior
            # active obligations must leave the current denominator or the
            # manifest contradicts its own evidenced refutation.  The external
            # migration backup retains the historical declaration bytes.
            refreshed_obligations = set(declarations)
            for kind in classification:
                refreshed_obligations.update(own_obligations[kind])
            refreshed_classification = set(classification)
            primary_kind = review.get("primary_kind")
            if (
                type(primary_kind) is str
                and primary_kind in registry
                and _is_original_primary_kind(registry, primary_kind)
            ):
                refreshed_classification.add(primary_kind)
            catalog[object_id] = {
                "classification": frozenset(refreshed_classification),
                "obligations": frozenset(refreshed_obligations),
            }
    # Root-role decisions are authored by the same exact ownership catalog but
    # sit outside the twelve additive consequence-kind review matrices.  They
    # must refresh with their owner's current byte denominator; preserving an
    # older answer here makes an explicit APPLIES/refutation fail freshness.
    for spec in package_semantic_ownership.SEMANTIC_OWNERSHIP_SPECS:
        if not spec.root_role_decisions:
            continue
        try:
            current = catalog[spec.object_id]
        except KeyError as exc:
            raise ValueError("PACKAGE_MIGRATION_REVIEW_CATALOG_INCOMPLETE") from exc
        current["classification"] = frozenset(
            set(current["classification"])
            | {decision.kind for decision in spec.root_role_decisions}
        )
    return catalog


def _manifest_reference_paths(references: object) -> set[str] | None:
    """Return a unique evidence path set only for well-formed references."""

    if type(references) is not list:
        return None
    paths: list[str] = []
    for reference in references:
        if (
            type(reference) is not dict
            or set(reference) != {"path", "sha256"}
            or type(reference.get("path")) is not str
            or type(reference.get("sha256")) is not str
        ):
            return None
        paths.append(reference["path"])
    if len(paths) != len(set(paths)):
        return None
    return set(paths)


def _installed_package_review_ids(rows: object) -> set[str]:
    """Recognize selected reviews by their full current manifest shape."""

    if type(rows) is not list:
        return set()
    review_catalog_ids = set(_package_review_refresh_catalog())
    catalog_rows = [
        row
        for row in rows
        if type(row) is dict and row.get("object_id") in review_catalog_ids
    ]
    if len(catalog_rows) != len({row["object_id"] for row in catalog_rows}):
        return set()
    rows_by_id = {
        row.get("object_id"): row
        for row in rows
        if type(row) is dict and type(row.get("object_id")) is str
    }
    installed: set[str] = set()
    for review_module in _PACKAGE_REVIEW_MODULES:
        for object_id, review in review_module.review_document().items():
            row = rows_by_id.get(object_id)
            if type(row) is not dict or row.get("kind") != review.get("primary_kind"):
                continue
            surfaces = row.get("surfaces")
            if type(surfaces) is not list or {
                surface.removeprefix("file:")
                for surface in surfaces
                if type(surface) is str and surface.startswith("file:")
            } != set(review.get("owned_paths", ())):
                continue
            classification = row.get("classification")
            obligations = row.get("obligations")
            if type(classification) is not dict or type(obligations) is not dict:
                continue
            complete = True
            for kind, expected in review.get("classification", {}).items():
                decision = classification.get(kind)
                if (
                    type(decision) is not dict
                    or decision.get("status") != expected.get("status")
                    or decision.get("reason") != expected.get("reason")
                    or _manifest_reference_paths(decision.get("evidence"))
                    != set(expected.get("evidence_paths", ()))
                ):
                    complete = False
                    break
            if not complete:
                continue
            for obligation_id, declaration in review.get("declarations", {}).items():
                binding = obligations.get(obligation_id)
                kind = obligation_id.split("-", 1)[0]
                expected_paths = set(
                    review["classification"][kind].get("evidence_paths", ())
                )
                if (
                    type(binding) is not dict
                    or type(binding.get("reason")) is not str
                    or not binding["reason"].strip()
                    or binding.get("declaration") != declaration
                    or _manifest_reference_paths(binding.get("evidence"))
                    != expected_paths
                ):
                    complete = False
                    break
            if complete:
                installed.add(object_id)
    return installed


def _source_semantic_profile_matches_rows(profile: object, rows: object) -> bool:
    """Bind a selected profile to every evidenced answer in its manifest."""

    if type(profile) is not dict or type(rows) is not list:
        return False
    try:
        decoded_sets = [json.loads(encoded) for encoded in profile["binding_sets"]]
    except (KeyError, TypeError, ValueError):
        return False
    profiled: dict[str, object] = {}
    try:
        for record in profile["records"]:
            path, _, _, binding_index = record.split("\t")
            profiled[path] = decoded_sets[int(binding_index)]
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return False

    bindings: dict[str, dict[str, dict[str, set[str]]]] = {}
    for row in rows:
        if type(row) is not dict or type(row.get("object_id")) is not str:
            return False
        object_id = row["object_id"]
        classification = row.get("classification", {})
        obligations = row.get("obligations", {})
        if type(classification) is not dict or type(obligations) is not dict:
            return False
        for kind, decision in classification.items():
            if type(decision) is not dict or decision.get("status") == "UNRESOLVED":
                continue
            paths = _manifest_reference_paths(decision.get("evidence"))
            if paths is None:
                return False
            for path in paths:
                binding = bindings.setdefault(path, {}).setdefault(
                    object_id, {"classifications": set(), "obligations": set()}
                )
                binding["classifications"].add(kind)
        for obligation_id, obligation in obligations.items():
            if type(obligation) is not dict:
                continue
            reason = obligation.get("reason")
            declaration = obligation.get("declaration", {})
            if type(declaration) is not dict:
                return False
            complete = (
                type(reason) is str and bool(reason.strip())
            ) or any(
                type(value) is str and bool(value.strip())
                for value in declaration.values()
            )
            if not complete:
                continue
            paths = _manifest_reference_paths(obligation.get("evidence"))
            if paths is None:
                return False
            for path in paths:
                binding = bindings.setdefault(path, {}).setdefault(
                    object_id, {"classifications": set(), "obligations": set()}
                )
                binding["obligations"].add(obligation_id)
    expected = {
        path: [
            {
                "object_id": object_id,
                "classifications": sorted(binding["classifications"]),
                "obligations": sorted(binding["obligations"]),
            }
            for object_id, binding in sorted(object_bindings.items())
        ]
        for path, object_bindings in sorted(bindings.items())
    }
    return profiled == expected


def reconstruct_predecessor_profile_topology(
    before: bytes, *, expected_before_digest: str,
) -> dict[str, Any]:
    """Reconstruct prior answer/path topology from exact supplied bytes only.

    This diagnostic never reads source files or changes a manifest. The returned
    profile retains the predecessor's path identities; it does not establish
    their current validity, an independent review, or publication authority.
    """
    if (
        type(before) is not bytes
        or not _is_sha256_digest(expected_before_digest)
        or bytes_digest(before) != expected_before_digest
    ):
        raise ValueError("PACKAGE_PREDECESSOR_DIGEST_DIFFERS")
    try:
        parsed = tier_zero_manifest._strict_json_document(before)
        document = expand_compact_document(parsed)
        rows = document["namespace"]["objects"]
        if type(rows) is not list or any(
            type(row) is not dict
            or type(row.get("object_id")) is not str
            or not row["object_id"]
            for row in rows
        ):
            raise ValueError("PACKAGE_PREDECESSOR_OBJECT_INVALID")
        identifiers = [row["object_id"] for row in rows]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("PACKAGE_PREDECESSOR_OBJECT_DUPLICATED")
        graph = next(row for row in rows if row["object_id"] == "vstd-package-graph")
        raw_profile = graph["payload"]["source_semantic_profile"]
        if type(raw_profile) is dict and raw_profile.get("schema_version") == pending_carry.SCHEMA:
            pending_carry.inspect_profile(raw_profile, rows)
        try:
            profile = pending_carry.baseline_profile(raw_profile)
        except ValueError as exc:
            records = raw_profile.get("records") if type(raw_profile) is dict else None
            if type(records) is list and any(
                type(record) is str and len(record.split("\t")) == 4
                and not canonical_source_semantic_path(record.split("\t")[0])
                for record in records
            ):
                raise ValueError("PACKAGE_PREDECESSOR_PROFILE_PATH_INVALID") from exc
            raise
    except (KeyError, StopIteration, TypeError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith((
            "PACKAGE_PREDECESSOR_OBJECT_", "PACKAGE_PREDECESSOR_PROFILE_PATH_INVALID"
        )):
            raise
        raise ValueError("PACKAGE_PREDECESSOR_PROFILE_INVALID") from exc

    binding_sets = [json.loads(encoded) for encoded in profile["binding_sets"]]
    prior_paths: dict[str, tuple[str, str]] = {}
    prior_bindings: set[tuple[str, str, str, str]] = set()
    for record in profile["records"]:
        path, semantic_kind, semantic_digest, index = record.split("\t")
        if not canonical_source_semantic_path(path):
            raise ValueError("PACKAGE_PREDECESSOR_PROFILE_PATH_INVALID")
        prior_paths[path] = (semantic_kind, semantic_digest)
        seen_objects: set[str] = set()
        for binding in binding_sets[int(index)]:
            object_id = binding["object_id"]
            if object_id in seen_objects:
                raise ValueError("PACKAGE_PREDECESSOR_PROFILE_DUPLICATED_BINDING")
            seen_objects.add(object_id)
            for scope in ("classifications", "obligations"):
                for answer in binding[scope]:
                    key = (path, object_id, scope, answer)
                    if key in prior_bindings:
                        raise ValueError("PACKAGE_PREDECESSOR_PROFILE_DUPLICATED_BINDING")
                    prior_bindings.add(key)

    expected_bindings: set[tuple[str, str, str, str]] = set()
    for row in rows:
        object_id = row["object_id"]
        for scope, name in (("classifications", "classification"), ("obligations", "obligations")):
            collection = row.get(name)
            if type(collection) is not dict:
                raise ValueError("PACKAGE_PREDECESSOR_ANSWER_INVALID")
            for answer_id, answer in collection.items():
                if type(answer_id) is not str or not answer_id or type(answer) is not dict:
                    raise ValueError("PACKAGE_PREDECESSOR_ANSWER_INVALID")
                references = answer.get("evidence")
                if _manifest_reference_paths(references) is None or any(
                    not canonical_source_semantic_path(ref["path"])
                    or not _is_sha256_digest(ref["sha256"])
                    for ref in references
                ):
                    raise ValueError("PACKAGE_PREDECESSOR_EVIDENCE_INVALID")
                if type(answer.get("reason")) is not str:
                    raise ValueError("PACKAGE_PREDECESSOR_ANSWER_INVALID")
                if scope == "classifications":
                    status = answer.get("status")
                    if status not in {"APPLIES", "DOES_NOT_APPLY", "UNRESOLVED"}:
                        raise ValueError("PACKAGE_PREDECESSOR_ANSWER_INVALID")
                    active = status != "UNRESOLVED"
                else:
                    declaration = answer.get("declaration")
                    if type(declaration) is not dict or any(
                        type(key) is not str or type(value) is not str
                        for key, value in declaration.items()
                    ):
                        raise ValueError("PACKAGE_PREDECESSOR_ANSWER_INVALID")
                    active = bool(answer["reason"].strip()) or any(
                        value.strip() for value in declaration.values()
                    )
                if active:
                    for reference in references:
                        expected_bindings.add((reference["path"], object_id, scope, answer_id))

    if {key[0] for key in expected_bindings} - set(prior_paths):
        raise ValueError("PACKAGE_PREDECESSOR_UNPROFILED_EVIDENCE")
    if prior_bindings - expected_bindings:
        raise ValueError("PACKAGE_PREDECESSOR_PROFILE_EXTRA_BINDING")

    by_path: dict[str, dict[str, dict[str, set[str]]]] = {}
    for path, object_id, scope, answer in expected_bindings:
        binding = by_path.setdefault(path, {}).setdefault(
            object_id, {"classifications": set(), "obligations": set()}
        )
        binding[scope].add(answer)
    expanded = {
        path: [
            {"object_id": object_id, "classifications": sorted(binding["classifications"]),
             "obligations": sorted(binding["obligations"])}
            for object_id, binding in sorted(by_path.get(path, {}).items())
        ]
        for path in sorted(prior_paths)
    }
    encoded = {value_digest(bindings): canonical_bytes(bindings).decode("utf-8")
               for bindings in expanded.values()}
    binding_digests = sorted(encoded)
    indexes = {digest: index for index, digest in enumerate(binding_digests)}
    body = {key: deepcopy(value) for key, value in profile.items()
            if key not in {"binding_sets", "records", "digest"}}
    body["binding_sets"] = [encoded[digest] for digest in binding_digests]
    body["records"] = [
        "\t".join((path, *prior_paths[path], str(indexes[value_digest(expanded[path])])))
        for path in sorted(prior_paths)
    ]
    reconstructed = {**body, "digest": value_digest(body)}
    _validated_source_semantic_profile(reconstructed)
    if not _source_semantic_profile_matches_rows(reconstructed, rows):
        raise ValueError("PACKAGE_PREDECESSOR_PROFILE_TOPOLOGY_INCOMPLETE")
    return {
        "status": "TOPOLOGY_RECONSTRUCTION_DIAGNOSTIC",
        "authorization": "NOT_ESTABLISHED",
        "before_digest": expected_before_digest,
        "prior_profile_digest": profile["digest"],
        "reconstructed_profile": reconstructed,
        "additions": [
            {"path": path, "object_id": object_id, "scope": scope, "answer": answer}
            for path, object_id, scope, answer in sorted(expected_bindings - prior_bindings)
        ],
    }


def _validate_source_semantic_refresh(root: Path, document: dict) -> None:
    """Refuse to reseal reviewed answers after unreviewed semantic drift."""

    rows = document.get("namespace", {}).get("objects", [])
    graph = next(
        (
            row
            for row in rows
            if type(row) is dict and row.get("object_id") == "vstd-package-graph"
        ),
        None,
    )
    try:
        profile = pending_carry.validate_profile(
            graph["payload"]["source_semantic_profile"]
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(
            "PACKAGE_MIGRATION_SOURCE_SEMANTIC_PROFILE_DIFFERS"
        ) from exc
    if profile.get("schema_version") == pending_carry.SCHEMA:
        pending_carry.inspect_profile(profile, rows)
        profile = pending_carry.baseline_profile(profile)
    elif profile.get("schema_version") == pending_carry.COMPLETE_SCHEMA:
        pending_carry.inspect_profile(profile, rows)
        profile = pending_carry.baseline_profile(profile)
    elif not _source_semantic_profile_matches_rows(profile, rows):
        raise ValueError("PACKAGE_MIGRATION_SOURCE_SEMANTIC_PROFILE_DIFFERS")
    for record in profile["records"]:
        path, semantic_kind, semantic_sha256, _ = record.split("\t")
        try:
            current = source_semantic_identity(root, path)
        except (FileNotFoundError, OSError, ValueError) as exc:
            raise ValueError(
                "PACKAGE_MIGRATION_SOURCE_SEMANTICS_CHANGED:" + path
            ) from exc
        if (
            current["semantic_kind"] != semantic_kind
            or current["semantic_sha256"] != semantic_sha256
        ):
            raise ValueError("PACKAGE_MIGRATION_SOURCE_SEMANTICS_CHANGED:" + path)


def _has_authored_text(binding: dict[str, Any]) -> bool:
    """Whether an obligation binding carries reviewed text rather than a blank shell."""

    return bool(binding.get("reason")) or any(
        binding.get("declaration", {}).values()
    )


def _answer_changed_beyond_evidence_digests(before: Any, current: Any) -> bool:
    """A digest refresh alone is not evidence of a new semantic answer.

    Preserve evidence order, paths, and all other fields in the comparison.
    Malformed evidence cannot establish re-adoption. A substantive difference
    is only a change signal; it does not independently authenticate a review.
    """
    def projection(binding: Any) -> dict[str, Any] | None:
        if type(binding) is not dict or type(binding.get("evidence")) is not list:
            return None
        refs = binding["evidence"]
        try:
            namespace_manifest._compact_evidence(refs)
        except ValueError:
            return None
        return {
            **binding,
            "evidence": [{key: value for key, value in ref.items() if key != "sha256"}
                         for ref in refs],
        }

    prior, after = projection(before), projection(current)
    return prior is not None and after is not None and prior != after


def _reopen_rows(
    rows: dict[str, dict],
    deltas: list[dict[str, Any]],
    previous: dict[str, dict] | None = None,
) -> list[dict[str, Any]]:
    """Reopen, in place, every inherited answer the deltas name; return one gap per delta.

    ``previous`` are the rows this pass started from.  A named cell that differs from
    its previous value beyond evidence digests may be kept and reported as
    re-adopted. A digest-only change is inherited and reopens. A substantive
    change alone does not independently authenticate the claimed review. Without
    ``previous`` every named answer reopens.
    """
    gaps: list[dict[str, Any]] = []
    for delta in sorted(deltas, key=lambda item: (item["path"], item["object_id"])):
        row = rows.get(delta["object_id"])
        prior = (previous or {}).get(delta["object_id"]) or {}
        readopted_classifications: set[str] = set()
        readopted_obligations: set[str] = set()
        if row is not None:
            reason = (
                "Reopened: the semantics of "
                + delta["path"]
                + " changed after this answer was reviewed, so it is not "
                "inherited and must be reviewed again."
            )
            for kind in delta["classifications"]:
                decision = row["classification"].get(kind)
                if decision is not None and decision.get("status") != "UNRESOLVED":
                    before = prior.get("classification", {}).get(kind)
                    if _answer_changed_beyond_evidence_digests(before, decision):
                        readopted_classifications.add(kind)
                        continue
                    row["classification"][kind] = {
                        "status": "UNRESOLVED",
                        "reason": reason,
                        "evidence": [],
                    }
            for obligation_id in delta["obligations"]:
                binding = row["obligations"].get(obligation_id)
                if binding is not None:
                    before = prior.get("obligations", {}).get(obligation_id)
                    if (
                        _answer_changed_beyond_evidence_digests(before, binding)
                        and _has_authored_text(binding)
                    ):
                        readopted_obligations.add(obligation_id)
                        continue
                    row["obligations"][obligation_id] = {
                        "reason": "",
                        "evidence": [],
                        "declaration": {
                            field: "" for field in binding.get("declaration", {})
                        },
                    }
        gap = {
            "stage": "source_semantics",
            "gap": "SOURCE_SEMANTICS_CHANGED",
            "path": delta["path"],
            "object_id": delta["object_id"],
            "classifications": sorted(
                set(delta["classifications"]) - readopted_classifications
            ),
            "obligations": sorted(
                set(delta["obligations"]) - readopted_obligations
            ),
        }
        if readopted_classifications or readopted_obligations:
            gap["readopted_classifications"] = sorted(readopted_classifications)
            gap["readopted_obligations"] = sorted(readopted_obligations)
        gaps.append(gap)
    return gaps


def reopen_changed_source_answers(
    root: Path,
    document: dict,
    deltas: list[dict[str, Any]],
) -> tuple[dict, list[dict[str, Any]]]:
    """Reopen each reviewed answer bound to a source whose semantics changed.

    ``deltas`` are the refresh's own review-required entries (path, object,
    classification kinds, obligation ids).  A reviewed answer is a closed claim over
    the bytes it cited, so once those bytes change meaning it is not inherited: the
    applicability decision becomes UNRESOLVED and the obligation loses its authored
    text, exactly as if it had never been answered.  Nothing is refuted or
    approved here.  The source profile is regenerated over the answers that remain,
    so the strict refresh gate then sees only unchanged evidence.  The input is not
    mutated; each reopened coordinate is reported as a gap.
    """
    if not deltas:
        return document, []
    reopened = deepcopy(document)
    rows = {row["object_id"]: row for row in reopened["namespace"]["objects"]}
    gaps = _reopen_rows(rows, deltas)
    graph = rows.get("vstd-package-graph")
    if graph is not None:
        graph["payload"]["source_semantic_profile"] = source_semantic_profile(
            root, rows
        )
    return reopened, gaps


def _merge_previous_binding_maps(
    row: dict,
    prior: dict,
    refreshed: dict[str, frozenset[str]],
) -> None:
    """Preserve every prior binding except exact keys selected for re-review."""

    for field in ("classification", "obligations"):
        excluded = refreshed.get(field, frozenset())
        row[field].update(
            {
                key: deepcopy(value)
                for key, value in prior[field].items()
                if key not in excluded
            }
        )


def _replace_structural_instance_checks(
    namespace: dict,
    registry: dict[str, namespace_contracts.KindContract],
) -> list[dict]:
    """Retire only checks superseded by the fresh whole-package facet replay.

    Additive package polish now executes both registered structural facets over
    every current manifest record and the current full collection.  Historical
    selected certificates bind an older collection and would otherwise override
    that stronger current-byte observation.  This explicit migration operation
    removes only routes whose installed scope is structural; domain, execution,
    and graph evidence (including GRAPH-3.1) remains selected.  The referenced
    evidence files are deliberately not deleted.
    """

    checks = namespace.get("instance_checks", [])
    by_id = {row["object_id"]: row for row in namespace["objects"]}
    retained: list[dict] = []
    replaced: list[dict] = []
    for check in checks:
        try:
            row = by_id[check["object_id"]]
            represented_kind = namespace_contracts.ancestors(
                registry, row["kind"]
            )[-1]
            route = current_object_routes.select_current_object_route(
                semantic_version=check["semantic_version"],
                objective=check["coordinate"],
                represented_kind=represented_kind,
            )
        except (
            KeyError,
            TypeError,
            current_object_routes.CurrentObjectRouteRefusal,
        ) as exc:
            raise ValueError(
                "PACKAGE_MIGRATION_INSTANCE_SELECTION_UNCLASSIFIABLE"
            ) from exc
        if check["proposition_digest"] != route.module.PROPOSITION_DIGEST:
            raise ValueError("PACKAGE_MIGRATION_INSTANCE_PROPOSITION_DIFFERS")
        if route.scope in STRUCTURAL:
            replaced.append(deepcopy(check))
        else:
            retained.append(deepcopy(check))
    namespace["instance_checks"] = retained
    return replaced


_PACKAGE_GRAPH_COORDINATE = "GRAPH-3.1"
_PACKAGE_GRAPH_REPLACEMENT = "fresh-source-bound-package-graph-replay"
_PACKAGE_GRAPH_ADAPTER_PAYLOAD_FIELDS = {
    "element_kind",
    "scope",
    "nodes_digest",
    "edges_digest",
    "source_refresh_coordinate",
    "source_semantic_profile",
}


def _is_sha256_digest(value: object) -> bool:
    return (
        type(value) is str
        and value.startswith("sha256:")
        and len(value) == 71
        and all(character in "0123456789abcdef" for character in value[7:])
    )


def derived_package_graph_commitments(
    rows: dict[str, dict],
    registry: dict[str, namespace_contracts.KindContract],
    package_graph_id: str,
) -> dict[str, str] | None:
    """Project the final rows onto the package root's two dependency commitments.

    ``nodes_digest`` and ``edges_digest`` are projections of the member list and
    operand references, not reviewed judgements.  A root that does not declare both
    fields has nothing to derive and yields ``None``; rows that cannot be projected
    (an incomplete member list, an operand outside the package) raise ``ValueError``
    rather than being guessed at.  The caller's rows are never edited.
    """

    payload = rows[package_graph_id].get("payload")
    if (
        type(payload) is not dict
        or "nodes_digest" not in payload
        or "edges_digest" not in payload
    ):
        return None
    try:
        current: list[NamespaceObject] = []
        for row in rows.values():
            current_payload = deepcopy(row["payload"])
            current_kind = namespace_contracts.ancestors(registry, row["kind"])[-1]
            if current_kind == "GRAPH":
                current_payload["element_kind"] = namespace_contracts.ancestors(
                    registry, current_payload["element_kind"]
                )[-1]
            current.append(
                NamespaceObject.create(
                    row["object_id"], current_kind, current_payload, row["operands"]
                )
            )
        inputs = package_graph_representation.dependency_inputs(
            tuple(current), package_graph_id
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(
            "PACKAGE_MIGRATION_PACKAGE_GRAPH_DEPENDENCY_COMMITMENT_INVALID"
        ) from exc
    return {
        "nodes_digest": value_digest(inputs["nodes"]),
        "edges_digest": value_digest(inputs["edges"]),
    }


def _refresh_package_graph_dependency_commitments(
    rows: dict[str, dict],
    registry: dict[str, namespace_contracts.KindContract],
    package_graph_id: str,
) -> None:
    """Re-derive the enriched package root's declared dependency commitments.

    Migration adds and removes members, so carrying the previous arrays forward
    would leave the root declaring a dependency graph the same manifest no longer
    contains, and the fresh GRAPH adapter would then refute its own writer.
    """

    derived = derived_package_graph_commitments(rows, registry, package_graph_id)
    if derived is not None:
        rows[package_graph_id]["payload"].update(derived)


def _validate_package_graph_adapter_basis(
    namespace: dict,
    registry: dict[str, namespace_contracts.KindContract],
    package_graph_id: str,
    representation_updates: list[dict],
    files: dict[str, str],
    *,
    permit_stale_sha: bool = False,
) -> None:
    """Prove the would-be final manifest can use the fresh GRAPH adapter.

    Retirement is safe only after migration has produced the exact enriched
    package-root payload and refreshed representation update that the runtime
    adapter consumes.  The input update may legitimately be stale; this check
    therefore sees the final refreshed update and the current source census.
    """

    by_id = {row["object_id"]: row for row in namespace["objects"]}
    try:
        package_graph = by_id[package_graph_id]
        represented_kind = namespace_contracts.ancestors(
            registry, package_graph["kind"]
        )[-1]
    except (KeyError, TypeError) as exc:
        raise ValueError(
            "PACKAGE_MIGRATION_PACKAGE_GRAPH_RETIREMENT_UNCLASSIFIABLE"
        ) from exc
    if represented_kind != "GRAPH":
        raise ValueError(
            "PACKAGE_MIGRATION_PACKAGE_GRAPH_RETIREMENT_UNCLASSIFIABLE"
        )

    payload = package_graph.get("payload")
    if (
        type(payload) is not dict
        or set(payload) != _PACKAGE_GRAPH_ADAPTER_PAYLOAD_FIELDS
        or payload.get("element_kind") != "OBJECT"
        or payload.get("scope") != "retained_directed_graph"
        or not _is_sha256_digest(payload.get("nodes_digest"))
        or not _is_sha256_digest(payload.get("edges_digest"))
        or not _is_sha256_digest(payload.get("source_refresh_coordinate"))
    ):
        raise ValueError("PACKAGE_MIGRATION_PACKAGE_GRAPH_ADAPTER_PAYLOAD_INVALID")
    pending_carry.validate_profile(payload["source_semantic_profile"])

    current_objects: list[NamespaceObject] = []
    for row in namespace["objects"]:
        current_payload = deepcopy(row["payload"])
        current_kind = namespace_contracts.ancestors(registry, row["kind"])[-1]
        if current_kind == "GRAPH":
            current_payload["element_kind"] = namespace_contracts.ancestors(
                registry, current_payload["element_kind"]
            )[-1]
        current_objects.append(
            NamespaceObject.create(
                row["object_id"],
                current_kind,
                current_payload,
                row["operands"],
            )
        )
    try:
        dependency_inputs = package_graph_representation.dependency_inputs(
            tuple(current_objects), package_graph_id
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(
            "PACKAGE_MIGRATION_PACKAGE_GRAPH_DEPENDENCY_COMMITMENT_INVALID"
        ) from exc
    if (
        payload["nodes_digest"] != value_digest(dependency_inputs["nodes"])
        or payload["edges_digest"] != value_digest(dependency_inputs["edges"])
    ):
        raise ValueError(
            "PACKAGE_MIGRATION_PACKAGE_GRAPH_DEPENDENCY_COMMITMENT_DIFFERS"
        )

    expected_digest = NamespaceObject.create(
        package_graph["object_id"],
        represented_kind,
        payload,
        package_graph["operands"],
    ).digest
    if type(representation_updates) is not list:
        raise ValueError("PACKAGE_MIGRATION_PACKAGE_GRAPH_REPRESENTATION_REQUIRED")
    selected = [
        update
        for update in representation_updates
        if update.get("object_id") == package_graph_id
    ]
    if len(selected) != 1:
        raise ValueError("PACKAGE_MIGRATION_PACKAGE_GRAPH_REPRESENTATION_REQUIRED")
    update = selected[0]
    evidence = update.get("evidence")
    if (
        update.get("current_object_digest") != expected_digest
        or type(evidence) is not list
        or not evidence
    ):
        raise ValueError("PACKAGE_MIGRATION_PACKAGE_GRAPH_REPRESENTATION_INVALID")

    owned = {
        surface.split(":", 2)[1]
        for surface in package_graph.get("surfaces", [])
        if type(surface) is str
        and surface.startswith(("file:", "python:"))
        and len(surface.split(":", 2)) >= 2
    }
    references_valid = all(
        type(reference) is dict
        and set(reference) == {"path", "sha256"}
        and type(reference.get("path")) is str
        and (
            (
                permit_stale_sha
                and reference["path"] in files
                and _is_sha256_digest(reference.get("sha256"))
            )
            or files.get(reference["path"]) == reference.get("sha256")
        )
        for reference in evidence
    )
    if not references_valid or not any(
        reference["path"] in owned for reference in evidence
    ):
        raise ValueError(
            "PACKAGE_MIGRATION_PACKAGE_GRAPH_REPRESENTATION_EVIDENCE_INVALID"
        )


def _retire_package_graph_instance_check(
    namespace: dict,
    registry: dict[str, namespace_contracts.KindContract],
    package_graph_id: str,
    representation_updates: list[dict],
    files: dict[str, str],
) -> list[dict]:
    """Retire only the package root's superseded retained GRAPH-3.1 selection.

    The fresh package adapter derives the registered four-field graph-statics
    layout from the complete current object collection.  It does not supersede
    GRAPH-3.1 evidence for any other GRAPH or another coordinate selected for
    the package root.  Artifact files remain untouched.
    """

    _validate_package_graph_adapter_basis(
        namespace,
        registry,
        package_graph_id,
        representation_updates,
        files,
    )
    by_id = {row["object_id"]: row for row in namespace["objects"]}
    try:
        package_graph = by_id[package_graph_id]
        represented_kind = namespace_contracts.ancestors(
            registry, package_graph["kind"]
        )[-1]
    except (KeyError, TypeError) as exc:
        raise ValueError(
            "PACKAGE_MIGRATION_PACKAGE_GRAPH_RETIREMENT_UNCLASSIFIABLE"
        ) from exc
    if represented_kind != "GRAPH":
        raise ValueError(
            "PACKAGE_MIGRATION_PACKAGE_GRAPH_RETIREMENT_UNCLASSIFIABLE"
        )

    retained: list[dict] = []
    retired: list[dict] = []
    for check in namespace.get("instance_checks", []):
        if not (
            check.get("object_id") == package_graph_id
            and check.get("coordinate") == _PACKAGE_GRAPH_COORDINATE
        ):
            retained.append(deepcopy(check))
            continue
        try:
            route = current_object_routes.select_current_object_route(
                semantic_version=check["semantic_version"],
                objective=check["coordinate"],
                represented_kind=represented_kind,
            )
        except (
            KeyError,
            TypeError,
            current_object_routes.CurrentObjectRouteRefusal,
        ) as exc:
            raise ValueError(
                "PACKAGE_MIGRATION_PACKAGE_GRAPH_RETIREMENT_UNCLASSIFIABLE"
            ) from exc
        if check.get("proposition_digest") != route.module.PROPOSITION_DIGEST:
            raise ValueError("PACKAGE_MIGRATION_INSTANCE_PROPOSITION_DIFFERS")
        retired.append(deepcopy(check))
    if len(retired) > 1:
        raise ValueError("PACKAGE_MIGRATION_PACKAGE_GRAPH_SELECTION_DUPLICATED")
    namespace["instance_checks"] = retained
    return retired


def _instance_check_transition(before: dict, after: dict) -> dict:
    """Describe an exact selection transition without changing manifest bytes."""

    prior = before.get("namespace", {}).get("instance_checks", [])
    package_graph_ids = {
        row.get("object_id")
        for row in before.get("objects", [])
        if type(row) is dict and row.get("object_kind") == "GRAPH"
    }
    current_digests = {
        value_digest(check)
        for check in after.get("namespace", {}).get("instance_checks", [])
    }
    removed = []
    for check in prior:
        if value_digest(check) in current_digests:
            continue
        package_graph = (
            check.get("object_id") in package_graph_ids
            and check.get("coordinate") == _PACKAGE_GRAPH_COORDINATE
        )
        removed.append({
            "object_id": check["object_id"],
            "coordinate": check["coordinate"],
            "semantic_version": check["semantic_version"],
            "selection_digest": value_digest(check),
            "replacement_mechanism": (
                _PACKAGE_GRAPH_REPLACEMENT
                if package_graph
                else "fresh-current-package-facet-replay"
            ),
            "reason": (
                (
                    "The fresh source-bound package GRAPH adapter binds the complete "
                    "current object and collection and explicitly projects only the "
                    "registered four-field statics layout. This retires only the "
                    "package-root GRAPH-3.1 selection; it is not a generic graph "
                    "selection replacement. The historical evidence artifacts remain "
                    "on disk but are no longer an active package selection."
                )
                if package_graph
                else (
                    "The additive package VERIFIER now replays this registered "
                    "structural facet over the current object and current full package "
                    "collection. The historical evidence artifact remains on disk but "
                    "is no longer an active package selection."
                )
            ),
        })
    return {
        "prior_count": len(prior),
        "current_count": len(after.get("namespace", {}).get("instance_checks", [])),
        "replaced_count": len(removed),
        "replaced": removed,
    }


_NAMED = {
    **{
        path: ("vstd-invocation-ledger", "LEDGER", ["TRANSACTION"])
        for path in (
            "src/verifier/runtime/polish_invocation_ledger.py",
            "src/verifier/runtime/local_ledger_controls.py",
            "src/verifier/runtime/local_ledger_control_checks.py",
            "src/verifier/runtime/local_ledger_execution.py",
            "src/verifier/runtime/local_ledger_history.py",
            "src/verifier/runtime/local_ledger_worker.py",
        )
    },
    **{
        path: ("vstd-manifest-write", "TRANSACTION", [])
        for path in (
            "src/verifier/runtime/namespace_cli.py",
            "src/verifier/runtime/manifest_write_execution.py",
            "src/verifier/runtime/manifest_write_worker.py",
        )
    },
}


# The selected public HARNESS remains legacy owner metadata. These two bounded
# views identify the full row and sole representation update before and after
# the registered source-only transition. Neither view grants owner promotion.
_RETAINED_HARNESS_LAUNCH_VIEWS = {
    "predecessor": ("sha256:d328d918e35d5719f9750c2056eec0899a3ef132285a15b8170315b9e2917297",
                    "sha256:214ae96f2d081339111323bf12a9ca0c5e3890209c05f8183a31464b6da1ad0e"),
    "launch_only": ("sha256:d7164de0c4f75db437b0f65cd7e8968ce755bcbb0d163de177292e8aa0315a8c",
                    "sha256:f1aa096f4b811b4d44e3f95867aa5d1b9184b630f10e72ec45bb372e70c34517"),
    "worker_delegation": ("sha256:7cf7423bf7df56b06f2d83492cc402c964a00ad66a2b849c1c6f84096c0a47f1",
                  "sha256:9c298213f090010f9c4bee326f611211098ec17edc6cc85b3d8ec09b0df172a5"),
    "transaction_authority": ("sha256:d5d58358f6622890628b1a66e0c7f17f719b5813ce940ab4401d418fe1bdcb23",
                  "sha256:24351723ab6ac9bfa4428126b05bb57b4651f7e657346fcd96ff9a9c36cffc08"),
    "retained_request": ("sha256:f5543c16239ddc87de6374302b1e9552167e67a7f98e18db1832cad6593caa32",
                  "sha256:7589308d7cad27861407c49ed75b0d62ac7640e93559e708025f42a5135f87ef"),
    "fixture_recovery": ("sha256:14ba14304b6df08f993ca251e6e449912d0652b162bb61350ceed969589d6df4",
                  "sha256:7920a1a6e4448ee36906e4de16ad82d80a8a4bb1ed5846331d49e641e51cb85b"),
    "successor": ("sha256:62a9f148c0c8e558e15d2cb84d7c61578abd2855a35c50a82e2ee83877f245de", "sha256:e4f2ef84dff940ab7b9a5254216100cc3c1bca1c7a6ec30fa254e02c4c3e1183"),
    "peer_recovery": ("sha256:3178c1fcb7b30e3df1281b9c50c9a81f7ab52cecff11017262975eae3c741537",
                  "sha256:973f0c2e10cd0c514d6a85ea8be0456bdecf6e01b2bb239dc0d965e0a6ea1c92"),
    "launch_and_surfaces": ("sha256:de94213a04fc88aabf1bd7261e3e020d31a8fd44fc618e814f012381231c9dbc",
                  "sha256:f1aa096f4b811b4d44e3f95867aa5d1b9184b630f10e72ec45bb372e70c34517"),
}


# Each pair seals the complete prior and live source-produced role decision.
# Its evidence list binds the full byte-coordinate set, including unchanged files.
_REVIEWED_PRIMARY_TRANSITIONS = {
    "vstd-invocation-ledger": (
        "LEDGER", "sha256:8c492e0c76e3c1ff6bdb1d79c22c95108c643ef005fdfe292f807d1a83aff0b5",
        "sha256:add01130d867a36310e836b92a9adf813568aebb02e20df0093d8dd2025a94a0",
        ("src/verifier/runtime/local_ledger_controls.py", "src/verifier/runtime/local_ledger_execution.py",
         "src/verifier/runtime/polish_invocation_ledger.py"),
    ),
    "vstd-finite-record-issuance": (
        "TRANSACTION", "sha256:b4fe7ef1d155b645bc9a39f77ea5a7dc83b55e662ace95eec273f8b970dccc35",
        "sha256:d4968f01f0acdfbd16ebff021283c47106e69805cfe155c6da06a976aa18201c",
        ("src/verifier/runtime/finite_record_issuance.py",),
    ),
    "vstd-transaction-execution-coordinator": (
        "TRANSACTION", "sha256:5b61160e176cfb799e3211947111149b78cc8b93a3a8f7a66723f44a623c0510",
        "sha256:5b5ebbebd2136d1e3122c13cc53eefda84a0a5f89dd5c4dd61a30d8f3e7ec248",
        ("src/verifier/runtime/transaction_execution.py",),
    ),
    "vstd-generated-distribution-metadata": (
        "DATA", "sha256:a01bcd86938cef4f182c57ae3835522f9e4bd2950ed3625f7030f49ef89b3c29",
        "sha256:c13aedc949f5791a6013f8dfe7bdb708159c47ad1dbddff076de5e41b1a01b38",
        ("src/verifier_standard.egg-info/SOURCES.txt",),
    ),
    "vstd-package-semantic-ownership-policy": (
        "POLICY", "sha256:2d98f8bc7ee61a4ee178821a140b2fd48d837ce1a7df26cf368b61ae257aefea",
        "sha256:29688c302a893bab08b6d5664e062a4fd4c29092b2a44eb08bbcc239fdb5179f",
        ("src/verifier/runtime/package_semantic_ownership.py",
         "src/verifier/runtime/package_semantic_ownership_tests_fixtures.py"),
    ),
}


def _selected_primary_transition(owner, prior_decision, inventory):
    """Select the enrolled source transition by the complete prior decision."""
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:53eb09abb9dcb2043bd4fbefb90be735e06c27dbc9e0d35054a1e09834d989c3"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:c851a04af5b94e42f935d80f7de6c54074b32f25698be4540fca4891c806e95f"
            and inventory.get("src/verifier/runtime/package_semantic_ownership_domains_sim_model.py") ==
            "sha256:c8a64fefdc7eef6ed4099beaf26a5a9849aeb3f4078f72d05a770363341e3f47"):
        # The harness owner accepts the MODEL-3.2 Linux launch successor and the
        # MODEL hardware owner text names both backends; the selected policy
        # producer is replayed unchanged.
        return ("POLICY", value_digest(prior_decision),
                "sha256:6021ecc36fb7616dc2ffa7dc0eeccc7d2988d32d7b39e3ca363bc837122119cc",
                ("src/verifier/runtime/package_semantic_ownership.py",
                 "src/verifier/runtime/package_semantic_ownership_domains_sim_model.py"))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:aa668d5a439f16048c9bfa611b03afca21ad02aa7429a8d9adb38478f7ad995b"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:78696bc29285fd18b0bcbd4fe469b588110f82769e1c702d4049dc3e1ad3a3fc"):
        # The harness owner accepts the Tier 4 import-closure reasons-epoch launch
        # successor; the selected policy producer is replayed unchanged.
        return ("POLICY", value_digest(prior_decision),
                "sha256:53eb09abb9dcb2043bd4fbefb90be735e06c27dbc9e0d35054a1e09834d989c3",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:c0a95f05ef10dc2f89f1a20a72f9c00d24e7e222597864f66a1280a9e87a7dbd"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:d2e850227b49d28e7a4bc018621a27df701de0e9bde158c092ebd7016fccbf4a"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:b9c2aca1bd7d8c25fc36c855aa688af317e50ca797243302f08a6406903da789", ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:90ab4dab9cfd95e13f1b3f837a3de071f1750b7506e57f9ceb3290d565520e73"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") == "sha256:60a9ff5d36e6da9b4d5bc797b1f596b230cc55bff8450fe6fd77f5e9151ba92e"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:c0a95f05ef10dc2f89f1a20a72f9c00d24e7e222597864f66a1280a9e87a7dbd", ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:29130fb3d0a04dd62fc0dad2809be9eea29dcca1d767a5c2e9f80857382dd048"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") == "sha256:92a20c856ad32b5e1b594579ade15f2efcdb8ea3b0a218ee9820ee3ea52a0926"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:90ab4dab9cfd95e13f1b3f837a3de071f1750b7506e57f9ceb3290d565520e73", ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:b7a47179eabacaaab07b6d504c14f634e2970c468b0b6bab8d32f68b3b0a16a5"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") == "sha256:3a2dfe76074ab0e23ec2aec2b128d23a24d43c756ad7ac52e55f4b748aaf8c56"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:29130fb3d0a04dd62fc0dad2809be9eea29dcca1d767a5c2e9f80857382dd048", ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:2421d81d9f7942300311595dac8e64279efc8f12e6f97cd8272e551746a425de"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") == "sha256:d0f70f1d5e8468091b558a16ed2307a3ff485bb0e1c680120648642aead7f2cc"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:b7a47179eabacaaab07b6d504c14f634e2970c468b0b6bab8d32f68b3b0a16a5", ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:e0e4d7688605971bfe978b89220320686ce303a4c61e90bdff84a848e4cb4161"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") == "sha256:1c3b3d1eba175d7ff319d498c298d44dbb2f1ade79406f1bc75b602374f47904"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:2421d81d9f7942300311595dac8e64279efc8f12e6f97cd8272e551746a425de", ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:dca254a803734de31de41570b411f7deaa01c8b8ab9f13eaa6879c20a7a7f344"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") == "sha256:31e785c170b72af2be614dd07df03075a3a220af5914902fed3413706b595d8e"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:e0e4d7688605971bfe978b89220320686ce303a4c61e90bdff84a848e4cb4161", ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:b3b4dfd4a63dbec4772e1e8327fa91f59ee889f43db03e9d32c8de80a4b7f0c5"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") == "sha256:b53ce2b694ae1abf1e61fd66891dee80b80a30a28141510370c887c97ceedeb3"):
        return "POLICY", value_digest(prior_decision), "sha256:dca254a803734de31de41570b411f7deaa01c8b8ab9f13eaa6879c20a7a7f344", ("src/verifier/runtime/package_semantic_ownership.py",)
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:b47c693d947c81c1d57d2c39c25f9953e4e273fb2cd73590ffcf41e8bf53e10f"):
        path = "src/verifier/runtime/package_semantic_ownership.py"
        companion = "src/verifier/runtime/package_semantic_ownership_scripts_examples.py"
        if (inventory.get(path) == "sha256:922bb3bfc2ba240e644c102b3b9340898005aee85c14cf85b204e48b0a402d7d"
                and inventory.get(companion) == "sha256:271d1174d4544ad7c72e7934d2b7278e527efacbe4cbad7781a9cfac76b9e3bb"):
            return "POLICY", value_digest(prior_decision), "sha256:6a471371ea96091207126dd544a45c8eecae21b77f77c7aebc5bff603aaaea19", (path, companion)
        if inventory.get(path) == "sha256:922bb3bfc2ba240e644c102b3b9340898005aee85c14cf85b204e48b0a402d7d":
            return ("POLICY", value_digest(prior_decision),
                    "sha256:ecf7fbd6c852071d74dd9d87964868f98c81e76abf266240fbe855a669472f6f", (path,))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:e5814c970ab1acc522dbbc70929637f88470924b4dc813703c9835437c107a00"):
        path = "src/verifier/runtime/package_semantic_ownership_domains_systems.py"
        if inventory.get(path) == "sha256:1fb0297b804b71683fa2dd65d985737e8b451ca6618dca1c98458175b36aa1e3":
            return (
                "POLICY",
                value_digest(prior_decision),
                "sha256:b47c693d947c81c1d57d2c39c25f9953e4e273fb2cd73590ffcf41e8bf53e10f",
                (path,),
            )
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:23f8539f295c0559af37e962fde4b88ccebb151829d75dddc51726efa0792681"):
        path = "src/verifier/runtime/package_semantic_ownership.py"
        if inventory.get(path) == "sha256:51bc6434a67001214713474c33a74889abb30f9bf6480dee0447ff4f83c98a67":
            return (
                "POLICY",
                value_digest(prior_decision),
                "sha256:e5814c970ab1acc522dbbc70929637f88470924b4dc813703c9835437c107a00",
                (path,),
            )
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:ef70e6d3e805a63569715dad9864bd83efd20070c388aa583000b10a4684665c"):
        path = "src/verifier/runtime/package_semantic_ownership.py"
        successor = {
            "sha256:4b4ef22279336d7546be3732b19d25c1422e9b1b57de5066fc30358915ce0ec3":
                "sha256:8ab9f946d3ba127ca8a29c3749b8a3ae018ca73d1267da6789e5db0a72e15710",
            "sha256:f36ec2ea4c8f858cb94d99fcecfbeb498d4ab72e0e5f5109b288740c718c6213":
                "sha256:23f8539f295c0559af37e962fde4b88ccebb151829d75dddc51726efa0792681",
        }.get(inventory.get(path))
        if successor is not None:
            return "POLICY", value_digest(prior_decision), successor, (path,)
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:29688c302a893bab08b6d5664e062a4fd4c29092b2a44eb08bbcc239fdb5179f"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:a926052fd203846a64f965c0073497793714f07ac4a93440802a24675140d602"):
        return ("POLICY", "sha256:29688c302a893bab08b6d5664e062a4fd4c29092b2a44eb08bbcc239fdb5179f",
                "sha256:ef70e6d3e805a63569715dad9864bd83efd20070c388aa583000b10a4684665c",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:35037c9ffbe9c42663e9f4e01653e1e1f6709d8445ac96693a824aec97475021"):
        return ("POLICY", "sha256:35037c9ffbe9c42663e9f4e01653e1e1f6709d8445ac96693a824aec97475021",
                "sha256:29688c302a893bab08b6d5664e062a4fd4c29092b2a44eb08bbcc239fdb5179f",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:6a471371ea96091207126dd544a45c8eecae21b77f77c7aebc5bff603aaaea19"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:dfc4798b1f62dca7d483a838fecf4e989f9b8eb3f976fc259052e71505918b19"):
        return ("POLICY", "sha256:6a471371ea96091207126dd544a45c8eecae21b77f77c7aebc5bff603aaaea19",
                "sha256:6e070335d36837b0729a00dd0484f7bb05386756ca305d7ecdaea0d69c5a7ca3",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:6e070335d36837b0729a00dd0484f7bb05386756ca305d7ecdaea0d69c5a7ca3"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:cf2ede5beb9f2d6bc376ef14e6a244d3c551cfa5cb73915b3414ffa94fd6783f"):
        return ("POLICY", "sha256:6e070335d36837b0729a00dd0484f7bb05386756ca305d7ecdaea0d69c5a7ca3",
                "sha256:b992836246c267250e37cf761ceccf35e2c13e6ced146be1a8aa59e7a7dcbc9a",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:b992836246c267250e37cf761ceccf35e2c13e6ced146be1a8aa59e7a7dcbc9a"):
        central = "src/verifier/runtime/package_semantic_ownership.py"
        inventory_review = "src/verifier/runtime/package_semantic_ownership_current_untracked.py"
        if (inventory.get(central) == "sha256:1df58828daca9a8e7850d367b81bbd20ba0f6ae6d9ca4caae42c077d2a473d40"
                and inventory.get(inventory_review) == "sha256:f1feffd6443aad5f4f899409fef5515a4af2156db6d0bf930f6340e87079ee99"):
            return "POLICY", value_digest(prior_decision), "sha256:4564b6e6285f205cba62420120626cdccfb0e24a21613e2f4b11f7018d4353d0", (central, inventory_review)
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:4564b6e6285f205cba62420120626cdccfb0e24a21613e2f4b11f7018d4353d0"):
        path = "src/verifier/runtime/package_semantic_ownership.py"
        if inventory.get(path) == "sha256:8a21deb7e57e5bbe1e6b1bd7b1094bc4f8c583ac9da2c35bdfba3352e3024d39":
            return "POLICY", value_digest(prior_decision), "sha256:b3b4dfd4a63dbec4772e1e8327fa91f59ee889f43db03e9d32c8de80a4b7f0c5", (path,)
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:5c7f398582233ff4967a9b1ac139630d44d2dfd927b912e90d34b293921e63cc"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:fdebaa3182ec404c58ceee43f8d8ee1626abbfd816f092e7acd33e7003194907"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:4f04b89dba0b07be69a309f09fedc713be03e3cfc5e0a0d9114859a665944050",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:4f04b89dba0b07be69a309f09fedc713be03e3cfc5e0a0d9114859a665944050"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:3d7672cdd07ea8dced18543a3a40cd627d9caffe6d6167708b65c4e92375780f"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:1dea15c636b8f8c41982b2ab1b92c93b3ee83367dc84f57748ff23e4e73eb3e3",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:1dea15c636b8f8c41982b2ab1b92c93b3ee83367dc84f57748ff23e4e73eb3e3"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:cc34d60b5be0eb1d8d51824ff64400263e300d34ee82cbd5813e99ab59c23440"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:897f3ae0a9a33a7b0cb2c147b7cea1716722c58cee8ebd49615a9175faeff177",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:897f3ae0a9a33a7b0cb2c147b7cea1716722c58cee8ebd49615a9175faeff177"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:9e74a098d4eab5d505a082f23e9559631632b987ecb732f7367c81233df9b202"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:2182795c34d2e5e982217c199641e7be8a5229d5854f6e8ff7dfabaf4ab4945e",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:2182795c34d2e5e982217c199641e7be8a5229d5854f6e8ff7dfabaf4ab4945e"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:2b349fe4708e2bbefb2b99948240a403d576c201a26388a397e92de966c0842d"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:2dd41e3219b6610711d40dbbf5717a492718e8197eb96c8a87dae9c7bd63abdf",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:2dd41e3219b6610711d40dbbf5717a492718e8197eb96c8a87dae9c7bd63abdf"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:ce67bff41f2c4d506348e6d25fefbd2437033d52d2bbadf5b0751949a0a8712b"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:9554f7e7f67942e8aad59a432774173691ab2cccb4bd2303c4ccbe2edb6cc72a",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:9554f7e7f67942e8aad59a432774173691ab2cccb4bd2303c4ccbe2edb6cc72a"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:17913aca6ca504fb18fe0a14cd24a9574a2ff33d1679a4cd53d3580227e75d23"):
        return ("POLICY", value_digest(prior_decision),
                "sha256:7d0e6fb7615a0eccc3882fc69c0d264db03d10cf418917fff84d30d775b9478f",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:9554f7e7f67942e8aad59a432774173691ab2cccb4bd2303c4ccbe2edb6cc72a"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:4cab4a72fb5e958731e938d1191f9bbd1864ce14d10f3a96a3b38e402dee3ddb"):
        # Polish 4: the harness owner accepts the namespace-admission launch
        # successor; the selected policy producer is replayed unchanged.
        return ("POLICY", value_digest(prior_decision),
                "sha256:9f07818ff057b3ad153df2280fdd7a87ea151a5d87ab6736404dbb273661ea56",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    if (owner == "vstd-package-semantic-ownership-policy"
            and value_digest(prior_decision) == "sha256:9f07818ff057b3ad153df2280fdd7a87ea151a5d87ab6736404dbb273661ea56"
            and inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:5555f388e658daef0fb5d2d661bc673c7d0097904a44c726e7fd824d3a7f0187"):
        # Content-bound manifest: the harness owner accepts the tier-zero launch
        # successor; the selected policy producer is replayed unchanged.
        return ("POLICY", value_digest(prior_decision),
                "sha256:aa668d5a439f16048c9bfa611b03afca21ad02aa7429a8d9adb38478f7ad995b",
                ("src/verifier/runtime/package_semantic_ownership.py",))
    current = _REVIEWED_PRIMARY_TRANSITIONS.get(owner)
    if (owner == "vstd-package-semantic-ownership-policy" and
            inventory.get("src/verifier/runtime/package_semantic_ownership.py") ==
            "sha256:62100604a2b714c8de89711fb0733302bb45344e89c4409e5a8991826941e2e3"):
        kind, predecessor, _, changed = current
        return kind, predecessor, "sha256:35037c9ffbe9c42663e9f4e01653e1e1f6709d8445ac96693a824aec97475021", changed
    return current


def _produce_reviewed_primary(root, rows, files, owner, kind, paths):
    if kind in {"LEDGER", "TRANSACTION"}:
        module = package_namespace_review if kind == "LEDGER" else package_semantic_review_operations
        review = module._REVIEWS[owner]
        if review.primary_kind != kind or tuple(paths) != review.owned_paths:
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_PRODUCER_SCOPE_DIFFERS")
        evidence = module._current_evidence(root, review.owned_paths, files, object_id=owner)
        return module._explicit_decision(review, kind, {ref["path"]: ref for ref in evidence})
    registry = namespace_contracts.namespace_registry()
    if kind == "DATA":
        produced = pending_carry._generated_metadata_current_compiler(root, list(rows.values()), files, registry)
    else:
        admission = package_semantic_review_admission
        review = admission._verified_reviews(admission._read_sources(root))[owner]
        if (kind != "POLICY" or review.applicable != (kind,) or review.refuted
                or (owner, kind) in admission._PRIMARY_LABEL_RESIDUALS):
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_PRODUCER_SCOPE_DIFFERS")
        produced = pending_carry._policy_source_compiler(root, list(rows.values()), files, registry, review)
    if len(produced) != 1 or produced[0]["object_id"] != owner:
        raise ValueError("PACKAGE_MIGRATION_PRIMARY_PRODUCER_SCOPE_DIFFERS")
    return produced[0]["classification"][kind]


def _readopt_reviewed_primaries(root: Path, rows: dict, previous: dict, files: dict, gaps: list[dict]) -> None:
    """Readopt only a selected reopened primary after replaying its original source producer."""
    changes = []
    for owner, (kind, predecessor, successor, changed) in _REVIEWED_PRIMARY_TRANSITIONS.items():
        selected = [gap for gap in gaps if gap["object_id"] == owner and kind in gap["classifications"]]
        if not selected:
            continue
        row, prior = rows[owner], previous[owner]
        old = prior["classification"][kind]
        _, predecessor, successor, changed = _selected_primary_transition(owner, old, files)
        if (prior["object_id"] != owner or row["object_id"] != owner or prior["kind"] != kind or row["kind"] != kind
                or value_digest(old) != predecessor or tuple(sorted(gap["path"] for gap in selected)) != changed
                or any(gap.get("stage") != "source_semantics" or gap.get("gap") != "SOURCE_SEMANTICS_CHANGED"
                       for gap in selected)):
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_SOURCE_SCOPE_DIFFERS:" + owner)
        reopened = {"status": "UNRESOLVED", "evidence": [],
                    "reason": f"Reopened: the semantics of {changed[0]} changed after this answer was reviewed, "
                              "so it is not inherited and must be reviewed again."}
        if row["classification"][kind] != reopened:
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_REOPENED_CELL_DIFFERS:" + owner)
        paths = [ref["path"] for ref in old["evidence"]]
        if tuple(sorted(ref["path"] for ref in old["evidence"] if files.get(ref["path"]) != ref["sha256"])) != changed:
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_SOURCE_DELTA_DIFFERS:" + owner)
        for namespace in (previous, rows):
            if sorted(paths) != sorted(s[5:] for s in namespace[owner]["surfaces"] if s.startswith("file:")):
                raise ValueError("PACKAGE_MIGRATION_PRIMARY_OWNERSHIP_DIFFERS:" + owner)
            if any("file:" + path in other["surfaces"] for oid, other in namespace.items()
                   if oid != owner for path in paths):
                raise ValueError("PACKAGE_MIGRATION_PRIMARY_OWNERSHIP_DIFFERS:" + owner)
        for path in paths:
            leaf = root / path
            if (leaf.resolve(strict=True) != leaf or not leaf.is_file() or leaf.stat().st_nlink != 1
                    or bytes_digest(leaf.read_bytes()) != files.get(path)):
                raise ValueError("PACKAGE_MIGRATION_PRIMARY_SOURCE_DIFFERS:" + owner)
        cell = _produce_reviewed_primary(root, rows, files, owner, kind, paths)
        if (cell.get("status") != "APPLIES" or value_digest(cell) != successor
                or cell["evidence"] != [{"path": path, "sha256": files[path]} for path in paths]):
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_SOURCE_REPLAY_DIFFERS:" + owner)
        changes.append((row, kind, cell, selected))
    for row, kind, cell, selected in changes:
        row["classification"][kind] = cell
        for gap in selected:
            gap["classifications"] = [key for key in gap["classifications"] if key != kind]
            gap["readopted_classifications"] = sorted(set(gap.get("readopted_classifications", ())) | {kind})


def _readopt_reviewed_harness_sources(
    root: Path, rows: dict[str, dict], files: dict[str, str],
    gaps: list[dict[str, Any]], protected: dict,
) -> None:
    """Re-evaluate only the exact classifications reopened by the reviewed scanner change."""
    from verifier.runtime import package_original_kind_catalog_retained as retained
    from verifier.runtime import package_original_kind_review as original

    owner = "vstd-harness"
    source = package_semantic_ownership._HARNESS_AST_SOURCE
    selected = [gap for gap in gaps if gap["object_id"] == owner and gap["path"] == source]
    if not selected:
        return
    profile = retained.RETAINED_PARTIAL_PROFILE
    assignment, = (entry for entry in profile.assignments if entry.object_id == owner)
    kinds = {cell.kind for cell in assignment.decisions} | {"LEDGER"}
    if (len(selected) != 1 or selected[0].get("stage") != "source_semantics"
            or selected[0].get("gap") != "SOURCE_SEMANTICS_CHANGED"
            or not kinds <= set(selected[0]["classifications"])
            or value_digest(protected) not in (
                _RETAINED_HARNESS_LAUNCH_VIEWS["successor"][0],
                _RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW[0],
                _PACKAGE_POLISH_4_ADMISSION_LAUNCH_VIEW[0],
                _PACKAGE_CONTENT_COORDINATE_LAUNCH_VIEW[0],
                _PACKAGE_TIER4_CLOSURE_REASON_LAUNCH_VIEW[0],
                _PACKAGE_MODEL_HARDWARE_LINUX_LAUNCH_VIEW[0],
            )
            or any(other["object_id"] == owner and other["path"] != source
                   and kinds.intersection(other["classifications"] + other.get("readopted_classifications", []))
                   for other in gaps)
            or files.get(source) != package_semantic_ownership._HARNESS_AST_SOURCE_DIGEST):
        raise ValueError("PACKAGE_MIGRATION_RETAINED_HARNESS_SOURCE_REVIEW_SCOPE_DIFFERS")
    row = rows[owner]
    reopened = {"status": "UNRESOLVED", "evidence": [],
                "reason": f"Reopened: the semantics of {source} changed after this answer was reviewed, "
                          "so it is not inherited and must be reviewed again."}
    if any(row["classification"].get(kind) != reopened for kind in kinds):
        raise ValueError("PACKAGE_MIGRATION_RETAINED_HARNESS_REOPENED_CELL_DIFFERS")
    review = package_namespace_review._REVIEWS[owner]
    package_namespace_review._require_refutation_anchors(root, review, object_id=owner)
    evidence = package_namespace_review._current_evidence(root, review.owned_paths, files, object_id=owner)
    checked = original.apply_original_kind_profile(root, rows, files, profile, selected_object_ids=(owner,))
    decisions = {answer.kind: checked[owner]["classification"][answer.kind] for answer in assignment.decisions}
    decisions["LEDGER"] = package_namespace_review._explicit_decision(
        review, "LEDGER", {ref["path"]: ref for ref in evidence})
    for kind, cell in decisions.items():
        compact = {**cell, "reason": namespace_consequences.compiled_classification_reason(cell["status"], cell["reason"])}
        if compact != protected["classification"][kind]:
            raise ValueError("PACKAGE_MIGRATION_RETAINED_HARNESS_SOURCE_REPLAY_DIFFERS")
    row["classification"].update(decisions)
    gap = selected[0]
    gap["readopted_classifications"] = sorted(set(gap.get("readopted_classifications", ())) | kinds)
    gap["classifications"] = sorted(set(gap["classifications"]) - kinds)


def _selected_retained_harness(document: dict) -> tuple[dict, dict] | None:
    rows = [row for row in document.get("namespace", {}).get("objects", ())
            if row.get("object_id") == "vstd-harness"]
    updates = [update for update in document.get("representation_updates", ())
               if update.get("object_id") == "vstd-harness"]
    if len(rows) != 1 or len(updates) != 1:
        return None
    return rows[0], updates[0]


_WINDOWS_FIXTURE_LAUNCH_VIEW = (
    "sha256:0c467ead93c2d15559da90c3adacfd795cb05ed73fbe18876eca07294f7a103e",
    "sha256:8e9e04ceacaf3ac698817c1e8aff1efa6dfaa667b6c91ddb0637eaef46d5bb4e",
)
_WINDOWS_FIXTURE_SOURCE_PATH = "src/verifier/runtime/fixture_recovery_inputs.py"
_WINDOWS_FIXTURE_SOURCE_DIGEST = "sha256:e5bcd96ee3320d3b43cd1a708856ff7d2da11ef8b642df319d7f8147bd0fca3a"
_WORKER_LIVENESS_LAUNCH_VIEW = (
    "sha256:59901d07bd07001a66416402f1529d24effede6825ecc016acaea119cc75065a",
    "sha256:a0dc438aa02c06022ca0ba1a52d2159d67d94da6043bc1de55b483f874947ae8",
)
_WORKER_LIVENESS_SOURCE_PATH = "src/verifier/runtime/worker_protocol_worker.py"
_WORKER_LIVENESS_SOURCE_DIGEST = "sha256:14fce2668312880229b5d5c5f5b11141247db926360c35e326efdc79d1eac34e"

_FIXTURE_LEDGER_LAUNCH_VIEW = (
    "sha256:6bac60194598cc4b66df359013b8d0b39fbd09ecd257dc86222d4e7f8d3f8164",
    "sha256:cba5ca4ac1f3794539f9fa9f838990bafc1ea87b63ca3caf3cf80d486e4d7cfd",
)


_MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW = ('sha256:a5619ad642267196a41158f25e108612a288ddeb7bd48b8b5be33ed92f4eb9ce', 'sha256:b177b573adbf842cfb118328cd919ed27bb1305cd1f6bfe7711541bd28155864')
_FIXTURE_DOCUMENTARY_COHORT_LAUNCH_VIEW = (
    "sha256:4a5949f66de4e69d4054c88ba13eb67a78cce62d6f6f02bd9b6a6c38172b03c2",
    "sha256:7ff93c23658b9e1db3f8af1724fc4c807f6ed2c30acd083ee1870a4f04fd7934",
)
_R26_PAGES_MARKER_FIXTURE_ADMISSION_LAUNCH_VIEW = (
    "sha256:261a8d8fd5fb0af7dffe0171ed4a767006fe5f0f04773444b08493e3a037cb8f",
    "sha256:9e235303564c31ebb50ceb7edc2d3be9f58bdf67388437b5699f0aaafd1320df",
)
_FIXTURE_PAGES_ONLY_LAUNCH_VIEW = (
    "sha256:aee82b200d613f1e4159dc39ab1b65311fcb73a19283a45624dfa5414b06371b",
    "sha256:591f9278da4f20618c27d702b78e681e1177148eeccfcbba5d69c0b9cc4453d6",
)
_FIXTURE_PAGES_SCHEMA_LAUNCH_VIEW = (
    "sha256:d72945a0ab1dfacefe4920a312adf27641e7a639040b10ea7dd237295f4c0677",
    "sha256:378127e969f9e7ed51833236f497f87d4162106e04e3188daea3de29200845c3",
)
_FIXTURE_RETAINED_FACET_DOCUMENTARY_LAUNCH_VIEW = (
    "sha256:e0140dc6a5c425e4cd6307ce0c0d25a034f4a61bd7c1e426cd7a0f382a78712d",
    "sha256:36e701a67e6ffb05070063e2221d89368970422c5938ceff59fbf7459662770c",
)

_FIXTURE_NO_LINK_DOCUMENTARY_LAUNCH_VIEW = (
    "sha256:f83c8df17406bb7b31373c16d97e31ea7242866a7a1df0c9181c130bdb51e707",
    "sha256:596a2c89bad861c856395418cff5ae9f26b524388e35be196a165f40aff4f508",
)
_MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_SOURCES = (
    ('src/verifier/runtime/manifest_write_worker.py', 'sha256:21dad3d7b40c9dc8e976e63aa502652224fd8125666f5d13d5ce4d1d3da11b61',
     'sha256:724241e5e90a1a85769684d7f02c05bcafafa7b4d156cf8f237c716ed9159cda', 52),
    (_WINDOWS_FIXTURE_SOURCE_PATH, 'sha256:59d709e64c39c13925ec702c03e53e914b07e210e946319bc02a693bf50ede2d',
     'sha256:b33c3ffc4b309fe311e85ae76f53f51094e90b6db8bc0596d0003f6f0b3e0130', 402),
)

_POLICY_ROUTE_LAUNCH_VIEW = (
    "sha256:1f94697f12e1ea5b819cb446cb4c4cab73f3a8dda01e44111e9a3b11c2d499a5",
    "sha256:120a41ec3fdb3cf14e7f658631a79b84160c9843b0b2840f5922192f2e0ffea0",
)

# Exact fixture-ledger / fixture-only exchange successor. All 46 call
# coordinates and annotations match the predecessor; only the two source
# bindings below changed.
_FIXTURE_ONLY_EXCHANGE_LAUNCH_VIEW = (
    "sha256:5a9dba3ef016a0eead590cec53743479d2b62dbee42b06e98a796fc90cdce502",
    "sha256:0a4f67a48e627f6d03cadd13080121ac4f81de8cb02bf2667055b3b6160ed5ca",
)
_FIXTURE_ONLY_EXCHANGE_PREDECESSOR_VIEW = (
    "sha256:95e7bbf21c7bdf82dd9d84718acbfea0cffddd03092d630b48dc2f4b06befe43",
    "sha256:d059b399497b50e6f07c88ee964d2e9fc12365db4c03c5c7e4979471b12cebd6",
)
_FIXTURE_ONLY_EXCHANGE_LF_LAUNCH_VIEW = (
    "sha256:62a9f148c0c8e558e15d2cb84d7c61578abd2855a35c50a82e2ee83877f245de",
    "sha256:e4f2ef84dff940ab7b9a5254216100cc3c1bca1c7a6ec30fa254e02c4c3e1183",
)
_FIXTURE_ONLY_EXCHANGE_LF_PREDECESSOR_VIEW = (
    "sha256:9e9b4920083d8ab0af8f2a2050c64d9c137debe90a534ac7f4e4eba336a22248",
    "sha256:0a4f67a48e627f6d03cadd13080121ac4f81de8cb02bf2667055b3b6160ed5ca",
)
_FIXTURE_ONLY_EXCHANGE_LAUNCH_SOURCES = (
    ("src/verifier/runtime/fixture_recovery_inputs.py",
     "sha256:620a3a910abb69eced95d1a97a1e329af297e226964041d32cae2294be5f3cbf",
     "sha256:ad6b01387b6414a061f6b9f51c2d3db87139185f901b1aa594c579cb5150bbcf", 568),
    ("src/verifier/runtime/package_execution.py",
     "sha256:96d9f2d076ad620ee44a774287e941aea7f38ec03c2eec175e7faf876a9d10a9",
     "sha256:d0d45994bd08615df109e9706bad51931c616cb58286c586e59ec56130440b61", 75),
)
_PREV_RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW = (
    "sha256:200438e501386940c8c1231d1c56745366e82bb971d943b979d386ce9a864521",
    "sha256:b255437aae24130193133d4b8157c9e5308af5b3fe1854c435842eabd2b4f1bd",
)
_RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW = (
    "sha256:26728b6d247872221ef7cf2480855547d854bbd156cb49e6cc72b50fe0ad8400",
    "sha256:eb30b7ff32fac2c4fbee9fb6276a5d6e3ffe0b5690638059e8c1117863caebdd",
)
_RELEASE_200_MARKER_LINEAGE_LAUNCH_SOURCES = (
    ("src/verifier/runtime/namespace_admission.py",
     "sha256:ff21a89e3fb37e5a065f70fd74bfb8625d1459d5579c68b73587a471182e5288",
     "sha256:206067f10d3cd72b3b7ce64579d8f30eba36de363432f4b580714e0218449078", {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": 315,
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": 391,
    }),
    ("src/verifier/runtime/fixture_recovery_inputs.py",
     "sha256:e103bfbc8feaf4d5a6eceabd1834f0fe0dfc0137d6e6d6592c1f34a9fe6d55a9",
     "sha256:1673f4413ab657638de0994ef343f845f590274423ac8d811eac2e851599cc4b", 568),
    ("src/verifier/runtime/self_polish_estate.py",
     "sha256:1a26bc07350ef53ce9d656b0d320384b610084cefda3d7c023782086fbab0305",
     "sha256:b8654093708a77ac08d07a6b20282b82196e3909b497b7c3d47a8b3d9bc68c3a", 237),
    ("src/verifier/runtime/tier_zero_reasoning/integration.py",
     "sha256:aa4cb34cd7d6aa4f56d239c70e506620d7f182390f63ad3d0d78be6a8c62e691",
     "sha256:49c23f17cdb9fdb6ff06c19d4ff840e3e4758f375ceda807b1bd96858a9c78fd", {
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1": 228,
        "src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._step|callee=subprocess.run|ordinal=1": 272,
    }),
)



# Exact launch views that the release-200 marker-lineage sources replay.
_RELEASE_200_MARKER_LINEAGE_LAUNCH_PREDECESSORS = frozenset((
    _FIXTURE_ONLY_EXCHANGE_LF_LAUNCH_VIEW,
    _PREV_RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW,
    ("sha256:67efe0f39dfd3a71b86cf589ea6e59948d07872431ac1a25b99b681bfee23f99",
     "sha256:1f601fcd7f55b83b3e043240fec2b040c71edb7e863bdb3d9b5f2ce5ba1cb586"),
    ("sha256:06044c38e4f37f6efa4d204ddb238e120d5c2516d16e09490ed84b19fdf19631",
     "sha256:1f601fcd7f55b83b3e043240fec2b040c71edb7e863bdb3d9b5f2ce5ba1cb586"),
))
# Polish 4 accepts the appended Tier 4 reasons ledger epoch in namespace
# admission. Only that file's bytes and module syntax change: both launch
# identities, their call syntax and their lines stay exactly as reviewed.
_PACKAGE_POLISH_4_ADMISSION_LAUNCH_VIEW = (
    "sha256:baf6778cb378530bcbdc562ff5989fca34815359312d7db90c547baa55891991",
    "sha256:7ffd6d196fb8b69e202fc812658a04f557e0a78c4da8e74f0c43e8c18bbbc00f",
)
_PACKAGE_POLISH_4_ADMISSION_LAUNCH_SOURCES = (
    ("src/verifier/runtime/namespace_admission.py",
     "sha256:a06470ee962a81f287026ec914d714f6cb22242081c56fa70f9ba34d5ae0ea44",
     "sha256:bc43a18348bfeb62f035c1f7296c3cc3ff8b75d3eff91eda0be4465a3b3d4513", {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": 315,
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": 391,
    }),
    # Polish 4: the historical fixture ledger read accepts the 64 MiB live root
    # ledger and still requires the normalized pre-Tier-4 prefix to fit 32 MiB.
    # The one selected git launch is unchanged; five added lines move it 568->573.
    ("src/verifier/runtime/fixture_recovery_inputs.py",
     "sha256:85a0d19dce36a7c940dbb0ef8515e4bcc9a13bedd5d2231b16e021aab1fb3191",
     "sha256:c1e348c2512071d01e66f502ae9118d51bf7e1657ef82ab223b8bcc75cca4ef0", 573),
    *_RELEASE_200_MARKER_LINEAGE_LAUNCH_SOURCES[2:],
)
# The manifest names the source it describes by content (tier_zero_manifest.
# source_content_coordinate), so tier-zero assessment validates it against that
# coordinate while the estate and report keep observing the commit. Only
# tier_zero.py's module syntax and bytes change: its one subprocess launch, the
# call syntax and the line (356) stay exactly as reviewed.
_PACKAGE_CONTENT_COORDINATE_LAUNCH_VIEW = (
    "sha256:f6a1bbe238b16168ab96b63e860ebb61895b37c2a6014e1bef3dc3a00ab12b84",
    "sha256:5480e7346bb2c872055cc43c62c6da9675a8213c3ea891851fe8fe7ef284cf6f",
)
_PACKAGE_CONTENT_COORDINATE_LAUNCH_SOURCES = (
    *_PACKAGE_POLISH_4_ADMISSION_LAUNCH_SOURCES,
    ("src/verifier/runtime/tier_zero.py",
     "sha256:9f9838eca9a29c79da85713fe520e5332286b115b5c45e674c1515bbf0e7d06c",
     "sha256:7c040869078b2157f7474409232929d6ce7a07809b34ef423b48e298e6e86993", 356),
)
# The Tier 4 import-closure ledger appends the KIND-4.90 REQUIRED reasons to the
# trailing Tier 4 block, so namespace admission and the fixture ledger read accept
# that one further reasons epoch. Only those two files' bytes and module syntax
# change: all three launch identities, their call syntax and their lines stay
# exactly as reviewed.
# The committed Tier 4 import-closure manifest carries this exact HARNESS view.
_PACKAGE_TIER4_CLOSURE_REASON_PREDECESSOR_VIEW = (
    "sha256:ae201de09107bcc10bd02a06d3d97f3ea71d50d3f6f75f109d8ef4b0cd496b8f",
    "sha256:5480e7346bb2c872055cc43c62c6da9675a8213c3ea891851fe8fe7ef284cf6f",
)
_PACKAGE_TIER4_CLOSURE_REASON_LAUNCH_VIEW = (
    "sha256:6630d4a55c0d959a18c9cef86179b13753ebe4d307acb384fa3205067f9fa0c1",
    "sha256:68b8a32068b766397f6d9bdb03fa79ea136b36530919326c5eb2f83875615e9c",
)
# The retained HARNESS selection after the MODEL-3.2 Linux backend adds its one
# reviewed launch to the Tier-4 closure view above.
_PACKAGE_MODEL_HARDWARE_LINUX_LAUNCH_VIEW = (
    "sha256:ef80cab652ae572f294b2630f2fc8fef05a7b3f096dbcb2421fab5a61c5ced99",
    "sha256:e17b2bfacbdd5782445d6d2736a39648e057590beb3333b8896e798f6ac6d3fc",
)
_PACKAGE_TIER4_CLOSURE_REASON_LAUNCH_SOURCES = (
    ("src/verifier/runtime/namespace_admission.py",
     "sha256:4357850da9c049bb72576341fcc7c15c92f3cc65b99e1e595e163c53b38f198a",
     "sha256:cc6d34266db5d1d4eab6e518d64efbc143537b79bef39e96b964dfb3e7e61f2e", {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": 315,
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": 391,
    }),
    ("src/verifier/runtime/fixture_recovery_inputs.py",
     "sha256:154ead62aa7bac11d2a4194ed4723dffa2bf93d0319d83ca90fb13c1a05fe75e",
     "sha256:2707c23bf0badcd39594edee78aa80734fc8dbc4e325718828e40a099627286d", 573),
    *_PACKAGE_CONTENT_COORDINATE_LAUNCH_SOURCES[2:],
)


def _prepare_windows_fixture_harness(root, document, prior, prior_update):
    """Replay one reviewed launcher source change against the entire selected harness."""
    return _prepare_retained_harness_file(root, document, prior, prior_update,
        path=_WINDOWS_FIXTURE_SOURCE_PATH, source_digest=_WINDOWS_FIXTURE_SOURCE_DIGEST,
        ast_digest="sha256:2218b482bc5ef41122d68684f566968ad090d1641da7c18b8f48b82920d47299",
        line=322, expected_view=_WINDOWS_FIXTURE_LAUNCH_VIEW, error_prefix="PACKAGE_WINDOWS_FIXTURE_LAUNCH")


# Only the MODEL-3.2 Linux backend transition adds a launch to a retained
# selection: the retained recapture otherwise requires an unchanged identity set.
def _retained_harness_launch_additions() -> tuple:
    return (_PACKAGE_HARNESS_MODEL_HARDWARE_LINUX_TRANSITION,)


def _apply_reviewed_harness_launch_addition(root, launches: list) -> list:
    """Replace a retained denominator by its catalog only through an exact reviewed addition."""
    prior_digest = value_digest(list(launches))
    catalog = list(package_harness_applicability.PACKAGE_LAUNCH_DECLARATIONS)
    for spec in _retained_harness_launch_additions():
        if spec["prior"] != prior_digest:
            continue
        if (value_digest(catalog) != spec["catalog"]
                or not _is_exact_harness_scope_transition(
                    list(launches), catalog,
                    package_harness_applicability.discover_repository(root),
                    transition=spec)):
            raise ValueError("PACKAGE_HARNESS_SCOPE_TRANSITION_DIFFERS")
        return [dict(row) for row in catalog]
    return launches


def _prepare_retained_harness_file(root, document, prior, prior_update, *, path,
        source_digest, ast_digest, line, expected_view, error_prefix):
    """Replay the full denominator with one exact reviewed file successor."""
    return _prepare_retained_harness_files(
        root, document, prior, prior_update, sources=((path, source_digest, ast_digest, line),),
        expected_view=expected_view, error_prefix=error_prefix,
    )


def _prepare_retained_harness_files(root, document, prior, prior_update, *,
        sources, expected_view, error_prefix):
    """Recapture a closed set of reviewed launch definitions through the same discovery."""
    row = deepcopy(prior)
    row["surfaces"] = package_semantic_ownership._review_current_harness_surfaces(root, row["surfaces"])
    launches = list(package_harness_applicability.declarations_from_manifest_owner(row))
    opening = {}
    for path, source_digest, ast_digest, location in sources:
        opening[path] = pending_carry._read_review_source(root, path)
        if bytes_digest(opening[path]) != source_digest:
            raise ValueError(error_prefix + "_SOURCE_DIFFERS")
        selected = [index for index, launch in enumerate(launches) if launch["path"] == path]
        if type(location) is dict:
            if not selected or set(location) != {launches[index]["launch_id"] for index in selected}:
                raise ValueError(error_prefix + "_SELECTION_DIFFERS")
            selected_locations = ((index, location[launches[index]["launch_id"]]) for index in selected)
        else:
            if len(selected) != 1 or type(location) is not int:
                raise ValueError(error_prefix + "_SELECTION_DIFFERS")
            selected_locations = ((selected[0], location),)
        for index, selected_line in selected_locations:
            launches[index] = {**launches[index], "source_sha256": source_digest,
                               "source_ast_sha256": ast_digest, "line": selected_line}
    launches = _apply_reviewed_harness_launch_addition(root, launches)
    checked = package_harness_applicability.refresh_source_bindings(root, launches)
    for path, _, _, locations in sources:
        if type(locations) is dict and {
            launch["launch_id"]: launch["line"] for launch in checked if launch["path"] == path
        } != locations:
            raise ValueError(error_prefix + "_LOCATION_DIFFERS")
    row["payload"]["direct_launch_denominator"] = package_harness_applicability.denominator_document(checked)
    if (sources is _RELEASE_200_MARKER_LINEAGE_LAUNCH_SOURCES or sources is _PACKAGE_POLISH_4_ADMISSION_LAUNCH_SOURCES
            or sources is _PACKAGE_CONTENT_COORDINATE_LAUNCH_SOURCES
            or sources is _PACKAGE_TIER4_CLOSURE_REASON_LAUNCH_SOURCES) and isinstance(row.get("classification"), dict):
        applicability_path = "src/verifier/runtime/package_harness_applicability.py"
        applicability_sha = bytes_digest((root / applicability_path).read_bytes())
        for cls_kind, cls_cell in list(row["classification"].items()):
            if isinstance(cls_cell, dict) and isinstance(cls_cell.get("evidence"), list):
                if any(ref.get("path") == applicability_path for ref in cls_cell["evidence"]):
                    row["classification"][cls_kind] = {
                        **cls_cell,
                        "evidence": [
                            {**ref, "sha256": applicability_sha} if ref.get("path") == applicability_path else ref
                            for ref in cls_cell["evidence"]
                        ],
                    }
    replacement = NamespaceObject.create(row["object_id"], "HARNESS", row["payload"], row["operands"])
    update = {**prior_update, "current_object_digest": replacement.digest,
        "evidence": [{"path": ref["path"], "sha256": bytes_digest((root / ref["path"]).read_bytes())}
                     for ref in prior_update["evidence"]]}
    if ((value_digest(row), value_digest(update)) != expected_view
            or any(pending_carry._read_review_source(root, path) != source
                   for path, source in opening.items())):
        raise ValueError(error_prefix + "_VIEW_DIFFERS")
    namespace = document["namespace"]
    return {**document, "namespace": {**namespace, "objects": [row if r is prior else r for r in namespace["objects"]]},
            "representation_updates": [update if u is prior_update else u for u in document["representation_updates"]]}, True


_R26_PAGES_MARKER_FIXTURE_ADMISSION_LAUNCH_SOURCES = (
    ("src/verifier/runtime/fixture_recovery_inputs.py",
     "sha256:fbef9004d003e67cd7c7a072b8ebbcd941144b7aff0efbd7434bd7925143de5c",
     "sha256:721684c7e69c807c2c7e88edfe7e4a648b702e9e4903f13dca706f856c7a8b2b", {
        "src/verifier/runtime/fixture_recovery_inputs.py|scope=<module>.<locals>.stage.<locals>.git|callee=subprocess.run|ordinal=1": 568,
    }),
    ("src/verifier/runtime/namespace_admission.py",
     "sha256:566d3286d0175a60fbcd9205831bfb79ce1ad06bd4d3bc551ab6a0a8e76bde7c",
     "sha256:72d51174b935f75e7e96ef9a02f1c8fb9695ce832f20974c3c29687751bb9d35", {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": 315,
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": 391,
    }),
)


_R26_DOCUMENTARY_ADMISSION_HANDOFF_LAUNCH_VIEW = (
    "sha256:c092c1f7d0cca1e29667b4158edd8be2f62937815f85ba5c4294217f59f12d92",
    "sha256:ef58e6d7e60f3d678cbf106ce6575d86003ad50af1c98680159a3bceec235ef5",
)
_R26_DOCUMENTARY_ADMISSION_HANDOFF_LAUNCH_SOURCES = (
    ("src/verifier/runtime/namespace_admission.py",
     "sha256:c519cf69878120924221c5263c063c142663ad673263088e37d0de784d37e2f6",
     "sha256:b375154661b442f0a7c86c8e00abd8a4f2f726d486cc8605c2ca9c4e8df9af1d", {
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1": 315,
        "src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1": 391,
    }),
)


def _prepare_retained_harness_refresh(root: Path, document: dict) -> tuple[dict, bool]:
    """Refresh one exact retained selection without installing reviewed owner metadata."""
    selected = _selected_retained_harness(document)
    if selected is None:
        return document, False
    prior, prior_update = selected
    view = (value_digest(prior), value_digest(prior_update))
    closure_sources = _PACKAGE_TIER4_CLOSURE_REASON_LAUNCH_SOURCES
    linux_added = (value_digest(list(package_harness_applicability.PACKAGE_LAUNCH_DECLARATIONS))
                   == _PACKAGE_HARNESS_MODEL_HARDWARE_LINUX_TRANSITION["catalog"])
    if (view in {_PACKAGE_TIER4_CLOSURE_REASON_LAUNCH_VIEW, _PACKAGE_MODEL_HARDWARE_LINUX_LAUNCH_VIEW}
            or (view in {_PACKAGE_CONTENT_COORDINATE_LAUNCH_VIEW, _PACKAGE_TIER4_CLOSURE_REASON_PREDECESSOR_VIEW} and all(
                bytes_digest(pending_carry._read_review_source(root, path)) == digest
                for path, digest, _, _ in closure_sources))):
        return _prepare_retained_harness_files(
            root, document, prior, prior_update, sources=closure_sources,
            expected_view=(_PACKAGE_MODEL_HARDWARE_LINUX_LAUNCH_VIEW if linux_added
                           else _PACKAGE_TIER4_CLOSURE_REASON_LAUNCH_VIEW),
            error_prefix="PACKAGE_TIER4_CLOSURE_REASON_LAUNCH")
    content_sources = _PACKAGE_CONTENT_COORDINATE_LAUNCH_SOURCES
    if (view == _PACKAGE_CONTENT_COORDINATE_LAUNCH_VIEW
            or (view in {_PACKAGE_POLISH_4_ADMISSION_LAUNCH_VIEW, _RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW,
                         *_RELEASE_200_MARKER_LINEAGE_LAUNCH_PREDECESSORS} and all(
                bytes_digest(pending_carry._read_review_source(root, path)) == digest
                for path, digest, _, _ in content_sources))):
        return _prepare_retained_harness_files(
            root, document, prior, prior_update, sources=content_sources,
            expected_view=_PACKAGE_CONTENT_COORDINATE_LAUNCH_VIEW, error_prefix="PACKAGE_CONTENT_COORDINATE_LAUNCH")
    polish_4_sources = _PACKAGE_POLISH_4_ADMISSION_LAUNCH_SOURCES
    if (view == _PACKAGE_POLISH_4_ADMISSION_LAUNCH_VIEW
            or (view in {_RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW, *_RELEASE_200_MARKER_LINEAGE_LAUNCH_PREDECESSORS} and all(
                bytes_digest(pending_carry._read_review_source(root, path)) == digest
                for path, digest, _, _ in polish_4_sources))):
        return _prepare_retained_harness_files(
            root, document, prior, prior_update, sources=polish_4_sources,
            expected_view=_PACKAGE_POLISH_4_ADMISSION_LAUNCH_VIEW, error_prefix="PACKAGE_POLISH_4_ADMISSION_LAUNCH")
    marker_lineage_sources = _RELEASE_200_MARKER_LINEAGE_LAUNCH_SOURCES
    if (view == _RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW
            or (view in _RELEASE_200_MARKER_LINEAGE_LAUNCH_PREDECESSORS and all(
                bytes_digest(pending_carry._read_review_source(root, path)) == digest
                for path, digest, _, _ in marker_lineage_sources))):
        return _prepare_retained_harness_files(
            root, document, prior, prior_update, sources=marker_lineage_sources,
            expected_view=_RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW, error_prefix="PACKAGE_RELEASE_200_MARKER_LINEAGE_LAUNCH")
    typed_facet_sources = _R26_DOCUMENTARY_ADMISSION_HANDOFF_LAUNCH_SOURCES
    if (view == _R26_DOCUMENTARY_ADMISSION_HANDOFF_LAUNCH_VIEW
            or (view == _R26_PAGES_MARKER_FIXTURE_ADMISSION_LAUNCH_VIEW and all(
                bytes_digest(pending_carry._read_review_source(root, path)) == digest
                for path, digest, _, _ in typed_facet_sources))):
        return _prepare_retained_harness_files(
            root, document, prior, prior_update, sources=typed_facet_sources,
            expected_view=_R26_DOCUMENTARY_ADMISSION_HANDOFF_LAUNCH_VIEW, error_prefix="PACKAGE_R26_DOCUMENTARY_ADMISSION_HANDOFF_LAUNCH")
    marker_sources = _R26_PAGES_MARKER_FIXTURE_ADMISSION_LAUNCH_SOURCES
    if (view == _R26_PAGES_MARKER_FIXTURE_ADMISSION_LAUNCH_VIEW
            or (view == _FIXTURE_PAGES_ONLY_LAUNCH_VIEW and all(
                bytes_digest(pending_carry._read_review_source(root, path)) == digest
                for path, digest, _, _ in marker_sources))):
        return _prepare_retained_harness_files(
            root, document, prior, prior_update, sources=marker_sources,
            expected_view=_R26_PAGES_MARKER_FIXTURE_ADMISSION_LAUNCH_VIEW, error_prefix="PACKAGE_R26_PAGES_MARKER_FIXTURE_ADMISSION_LAUNCH")
    pages_only_source = "sha256:e32549e72ac3c3ccff3a75fb4b134d2878affa07ee1318d0209d58f4278f1229"
    if (view == _FIXTURE_PAGES_ONLY_LAUNCH_VIEW or
            (view == _FIXTURE_PAGES_SCHEMA_LAUNCH_VIEW and bytes_digest(
                pending_carry._read_review_source(root, _WINDOWS_FIXTURE_SOURCE_PATH)) == pages_only_source)):
        return _prepare_retained_harness_file(root, document, prior, prior_update,
            path=_WINDOWS_FIXTURE_SOURCE_PATH, source_digest=pages_only_source,
            ast_digest="sha256:0d9b727d1eb7d6f58c092e884e77a427b3ee44b4c8715cbae82673612eb9ec5a",
            line=523, expected_view=_FIXTURE_PAGES_ONLY_LAUNCH_VIEW,
            error_prefix="PACKAGE_FIXTURE_PAGES_ONLY_LAUNCH")
    pages_schema_source = "sha256:95e52cb25c9e9b9cba6470a7aa1d910f9c3178279763ad72d8bb7ce21b7ada35"
    if (view == _FIXTURE_PAGES_SCHEMA_LAUNCH_VIEW or
            (view == _FIXTURE_RETAINED_FACET_DOCUMENTARY_LAUNCH_VIEW and bytes_digest(
                pending_carry._read_review_source(root, _WINDOWS_FIXTURE_SOURCE_PATH)) == pages_schema_source)):
        return _prepare_retained_harness_file(root, document, prior, prior_update,
            path=_WINDOWS_FIXTURE_SOURCE_PATH, source_digest=pages_schema_source,
            ast_digest="sha256:da4ae1cbd264854efabee8abe33c438de7d035daf63fd2911030a29b7de4b65d",
            line=500, expected_view=_FIXTURE_PAGES_SCHEMA_LAUNCH_VIEW,
            error_prefix="PACKAGE_FIXTURE_PAGES_SCHEMA_LAUNCH")
    retained_facet_source = "sha256:b60b0f991364012015d2dd5247e07417aa7acf5c90b37a7dca1bdb8be502cba3"
    if (view == _FIXTURE_RETAINED_FACET_DOCUMENTARY_LAUNCH_VIEW or
            (view == _FIXTURE_NO_LINK_DOCUMENTARY_LAUNCH_VIEW and bytes_digest(
                pending_carry._read_review_source(root, _WINDOWS_FIXTURE_SOURCE_PATH)) == retained_facet_source)):
        return _prepare_retained_harness_file(root, document, prior, prior_update,
            path=_WINDOWS_FIXTURE_SOURCE_PATH, source_digest=retained_facet_source,
            ast_digest="sha256:27c29b794994e010c0c6902ba0140333234c453f981ed9656fa969483a7494ff",
            line=474, expected_view=_FIXTURE_RETAINED_FACET_DOCUMENTARY_LAUNCH_VIEW,
            error_prefix="PACKAGE_FIXTURE_RETAINED_FACET_DOCUMENTARY_LAUNCH")
    next_fixture_source = "sha256:f32354c0c6ffd2b36a9b7af8fc75b6c436fee851dd3bb7a58f9aa2592f3c37d0"
    if (view == _FIXTURE_NO_LINK_DOCUMENTARY_LAUNCH_VIEW or
            (view == _FIXTURE_DOCUMENTARY_COHORT_LAUNCH_VIEW and bytes_digest(
                pending_carry._read_review_source(root, _WINDOWS_FIXTURE_SOURCE_PATH)) == next_fixture_source)):
        return _prepare_retained_harness_file(root, document, prior, prior_update,
            path=_WINDOWS_FIXTURE_SOURCE_PATH, source_digest=next_fixture_source,
            ast_digest="sha256:c4331861c4ebcf0a522431ca1ff7a2d98904da79d71d3453b50d20601f43a4ee",
            line=430, expected_view=_FIXTURE_NO_LINK_DOCUMENTARY_LAUNCH_VIEW,
            error_prefix="PACKAGE_FIXTURE_NO_LINK_DOCUMENTARY_LAUNCH")
    fixture_source = "sha256:f6cd4a4a2bbad7b0b4f8a5d3016019c75dc1fd7f8e1a56b74c6cb42a25baee39"
    if (view == _FIXTURE_DOCUMENTARY_COHORT_LAUNCH_VIEW or
            (view == _MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW and bytes_digest(
                pending_carry._read_review_source(root, _WINDOWS_FIXTURE_SOURCE_PATH)) == fixture_source)):
        return _prepare_retained_harness_file(root, document, prior, prior_update,
            path=_WINDOWS_FIXTURE_SOURCE_PATH, source_digest=fixture_source,
            ast_digest="sha256:7b8c313e885107577c1ad29c148eb6280633a39a5e02d9df76001c02a06a4aba",
            line=415, expected_view=_FIXTURE_DOCUMENTARY_COHORT_LAUNCH_VIEW,
            error_prefix="PACKAGE_FIXTURE_DOCUMENTARY_COHORT_LAUNCH")
    if (view == _FIXTURE_ONLY_EXCHANGE_LF_LAUNCH_VIEW
            or (view in (_FIXTURE_ONLY_EXCHANGE_LAUNCH_VIEW,
                         _FIXTURE_ONLY_EXCHANGE_LF_PREDECESSOR_VIEW) and all(
                bytes_digest(pending_carry._read_review_source(root, path)) == source_digest
                for path, source_digest, _, _ in _FIXTURE_ONLY_EXCHANGE_LAUNCH_SOURCES))):
        return _prepare_retained_harness_files(
            root, document, prior, prior_update, sources=_FIXTURE_ONLY_EXCHANGE_LAUNCH_SOURCES,
            expected_view=_FIXTURE_ONLY_EXCHANGE_LF_LAUNCH_VIEW,
            error_prefix="PACKAGE_FIXTURE_ONLY_EXCHANGE_LAUNCH",
        )
    if (view == _FIXTURE_ONLY_EXCHANGE_LAUNCH_VIEW
            or (view == _FIXTURE_ONLY_EXCHANGE_PREDECESSOR_VIEW and all(
                bytes_digest(pending_carry._read_review_source(root, path)) == source_digest
                for path, source_digest, _, _ in _FIXTURE_ONLY_EXCHANGE_LAUNCH_SOURCES))):
        return _prepare_retained_harness_files(
            root, document, prior, prior_update, sources=_FIXTURE_ONLY_EXCHANGE_LAUNCH_SOURCES,
            expected_view=_FIXTURE_ONLY_EXCHANGE_LAUNCH_VIEW,
            error_prefix="PACKAGE_FIXTURE_ONLY_EXCHANGE_LAUNCH",
        )
    sources = _MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_SOURCES
    if (view == _MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW
            or (view == _FIXTURE_LEDGER_LAUNCH_VIEW and all(
                bytes_digest(pending_carry._read_review_source(root, path)) == source_digest
                for path, source_digest, _, _ in sources))):
        return _prepare_retained_harness_files(
            root, document, prior, prior_update, sources=sources,
            expected_view=_MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW,
            error_prefix="PACKAGE_MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH",
        )
    fixture_digest = "sha256:29ef63e09a9650eef1766e4ba0d61b6db83d44824c3eafdd52596cf66cd12e17"
    if (view == _FIXTURE_LEDGER_LAUNCH_VIEW or
            (view == _POLICY_ROUTE_LAUNCH_VIEW and bytes_digest(
                pending_carry._read_review_source(root, _WINDOWS_FIXTURE_SOURCE_PATH)) == fixture_digest)):
        return _prepare_retained_harness_file(root, document, prior, prior_update,
            path=_WINDOWS_FIXTURE_SOURCE_PATH, source_digest=fixture_digest,
            ast_digest="sha256:0f57c7f82e17464beea70dab0f8b7bef3e95731a44155628a77675d6d2dacdde",
            line=389, expected_view=_FIXTURE_LEDGER_LAUNCH_VIEW, error_prefix="PACKAGE_FIXTURE_LEDGER_LAUNCH")
    # Three reviewed POLICY source-route literals changed. The subprocess launch
    # and the remaining 45 declarations retain their exact source bindings.
    policy_engine = "src/verifier/runtime/policy_enforcement_execution.py"
    if (view == _POLICY_ROUTE_LAUNCH_VIEW or
            (view == _WORKER_LIVENESS_LAUNCH_VIEW and bytes_digest(
                pending_carry._read_review_source(root, policy_engine)) == "sha256:ce906add8402a131b8b60d76d6eca88566de11d5e569380fa023ab6a95c3b7dc")):
        return _prepare_retained_harness_file(root, document, prior, prior_update,
            path=policy_engine, source_digest="sha256:ce906add8402a131b8b60d76d6eca88566de11d5e569380fa023ab6a95c3b7dc",
            ast_digest="sha256:f37d36fcc55324f639019aa709c4014f9b72fa821ff520004d2d1f7d2f6561bf", line=1268,
            expected_view=_POLICY_ROUTE_LAUNCH_VIEW, error_prefix="PACKAGE_POLICY_ROUTE_LAUNCH")
    if (view == _WORKER_LIVENESS_LAUNCH_VIEW or
            (view == _WINDOWS_FIXTURE_LAUNCH_VIEW and bytes_digest(
                pending_carry._read_review_source(root, _WORKER_LIVENESS_SOURCE_PATH)
            ) == _WORKER_LIVENESS_SOURCE_DIGEST)):
        return _prepare_retained_harness_file(root, document, prior, prior_update,
            path=_WORKER_LIVENESS_SOURCE_PATH, source_digest=_WORKER_LIVENESS_SOURCE_DIGEST,
            ast_digest="sha256:bd788b4e0cfaa9504afd28aaa9b1a45d7a133664f9d9457899b953e2a36db11b",
            line=99, expected_view=_WORKER_LIVENESS_LAUNCH_VIEW, error_prefix="PACKAGE_WORKER_LIVENESS_LAUNCH")
    if (view == _WINDOWS_FIXTURE_LAUNCH_VIEW or
            (view == ("sha256:2c5fde4d7046e3fe1d0eb8bcc069d35b3c64f5c2d4ed9b6d7bcd9945a5d581a2",
                      "sha256:d0c81795b9158379077d3509702120c253cac9ef8c5c0995f147037dd2bebcff")
             and bytes_digest(pending_carry._read_review_source(root, _WINDOWS_FIXTURE_SOURCE_PATH)) == _WINDOWS_FIXTURE_SOURCE_DIGEST)):
        return _prepare_windows_fixture_harness(root, document, prior, prior_update)
    if view not in _RETAINED_HARNESS_LAUNCH_VIEWS.values():
        return document, False
    row = {**prior, "payload": dict(prior["payload"]),
           "surfaces": package_semantic_ownership._review_current_harness_surfaces(root, prior.get("surfaces"))}
    # Both complete row pins cover the exact affected classification coordinates.
    # Surface review above independently reads the successor implementation.
    row["classification"] = deepcopy(prior["classification"])
    for decision in row["classification"].values():
        for ref in decision["evidence"]:
            if (ref["path"] == package_semantic_ownership._HARNESS_AST_SOURCE
                    and ref["sha256"] in ("sha256:f00808ea7bdf7dbb8943069ee01f209f0648e90a3341d4afc1ee4dd5a431dd8e",
                                           "sha256:a961769019bcd571977bfe9bac796fc1b6da07d08d856f59d8e01e0bee31553c",
                                           "sha256:716064e07d020e108f62fc5946947b378cd8075b960a2a4b5a5d2e32d61321ba",
                                           "sha256:d8484e3724da64475d16c036bba0ec31a2e9a81f0a9fa735c17893fb204a61d0",
                                           "sha256:7c6497ed9fbdf9512ed7f86333363b4bdf073e5db11b560b249d302ed512b0c6",
                                           "sha256:aceb9e884475406bcff3ea4b1f0781019db1e4da1b36735207e128b2948f3f26")):
                ref["sha256"] = package_semantic_ownership._HARNESS_AST_SOURCE_DIGEST
    # The existing transition independently discovers all launch sites, checks
    # exact predecessor and successor semantics and recaptures current source.
    _refresh_harness_launch_denominator(root, row, prior, select_profile=True,
                                        refresh_reviewed=True, advance_reviewed=False)
    replacement = NamespaceObject.create(row["object_id"], "HARNESS", row["payload"], row["operands"])
    update = {**prior_update, "current_object_digest": replacement.digest,
              "evidence": [{"path": ref["path"], "sha256": bytes_digest((root / ref["path"]).read_bytes())}
                           for ref in prior_update["evidence"]]}
    if (value_digest(row), value_digest(update)) != _RETAINED_HARNESS_LAUNCH_VIEWS["successor"]:
        raise ValueError("PACKAGE_MIGRATION_RETAINED_HARNESS_REFRESH_DIFFERS")
    if view == _RETAINED_HARNESS_LAUNCH_VIEWS["successor"]:
        return document, True
    namespace = document["namespace"]
    return {**document,
            "namespace": {**namespace, "objects": [row if r is prior else r for r in namespace["objects"]]},
            "representation_updates": [update if u is prior_update else u for u in document["representation_updates"]]}, True


def _retained_harness_namespace_review_input(root: Path, row: dict, observed: dict, registry: dict) -> dict:
    """Separate later compiler output from the input to the earlier source review."""
    owner = "vstd-harness"
    seed = {**row, "obligations": {}}
    _apply_documented_obligation_bindings(root, {owner: seed}, observed, registry)
    source_review = package_namespace_review._REVIEWS[owner]
    deferred_kinds = {kind for kind in package_namespace_review.REVIEW_KINDS
                      if package_namespace_review._basis(source_review, kind) != "APPLIES"}
    expected = {name: cell for name, cell in seed["obligations"].items()
                if name.split("-", 1)[0] in deferred_kinds}
    deferred = {name: cell for name, cell in row["obligations"].items()
                if name.split("-", 1)[0] in deferred_kinds}
    if deferred != expected:
        raise ValueError("PACKAGE_MIGRATION_RETAINED_HARNESS_DOCUMENTED_BINDING_DIFFERS")
    marker = row["classification"].get("FINBOT")
    if (not namespace_consequences.is_compiled_role_decision(owner, "FINBOT", marker)
            or not namespace_consequences.is_nonstructural_role_decision(owner, "FINBOT", marker)
            or row["specializations"].count("FINBOT") != 1):
        raise ValueError("PACKAGE_MIGRATION_RETAINED_HARNESS_FINBOT_MARKER_DIFFERS")
    projected = {**row, "specializations": [kind for kind in row["specializations"] if kind != "FINBOT"],
                 "classification": {kind: cell for kind, cell in row["classification"].items() if kind != "FINBOT"},
                 "obligations": {name: cell for name, cell in row["obligations"].items() if name not in deferred}}
    # Reproduce the historical marker through the same consequence compiler
    # that will restore it after namespace review. Its obligations are demand only.
    replay = deepcopy(projected)
    _apply_required_consequence_kinds({owner: replay}, {owner: {"classification": {"FINBOT": marker}}},
                                      observed, registry, {})
    if (replay["classification"].get("FINBOT") != marker
            or replay["specializations"] != row["specializations"]):
        raise ValueError("PACKAGE_MIGRATION_RETAINED_HARNESS_FINBOT_REPLAY_DIFFERS")
    return projected


def _retained_harness_compiler_row(document: dict, spec: object, files: dict[str, str]) -> dict:
    selected = _selected_retained_harness(document)
    if selected is None or tuple(map(value_digest, selected)) not in (
        _RETAINED_HARNESS_LAUNCH_VIEWS["successor"], _WINDOWS_FIXTURE_LAUNCH_VIEW, _WORKER_LIVENESS_LAUNCH_VIEW,
        _POLICY_ROUTE_LAUNCH_VIEW, _FIXTURE_LEDGER_LAUNCH_VIEW, _MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW,
        _FIXTURE_DOCUMENTARY_COHORT_LAUNCH_VIEW,
        _R26_DOCUMENTARY_ADMISSION_HANDOFF_LAUNCH_VIEW,
        _R26_PAGES_MARKER_FIXTURE_ADMISSION_LAUNCH_VIEW,
        _FIXTURE_PAGES_ONLY_LAUNCH_VIEW,
        _FIXTURE_PAGES_SCHEMA_LAUNCH_VIEW,
        _FIXTURE_RETAINED_FACET_DOCUMENTARY_LAUNCH_VIEW,
        _FIXTURE_NO_LINK_DOCUMENTARY_LAUNCH_VIEW,
        _FIXTURE_ONLY_EXCHANGE_LAUNCH_VIEW,
        _FIXTURE_ONLY_EXCHANGE_LF_LAUNCH_VIEW,
        _FIXTURE_ONLY_EXCHANGE_LF_PREDECESSOR_VIEW,
        _RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW,
        _PACKAGE_POLISH_4_ADMISSION_LAUNCH_VIEW,
        _PACKAGE_CONTENT_COORDINATE_LAUNCH_VIEW,
        _PACKAGE_TIER4_CLOSURE_REASON_LAUNCH_VIEW,
        _PACKAGE_MODEL_HARDWARE_LINUX_LAUNCH_VIEW,
    ):
        raise ValueError("PACKAGE_MIGRATION_RETAINED_HARNESS_CARRY_DIFFERS")
    row, update = selected
    if (spec != package_semantic_ownership._reviewed_harness_spec()
            or any(files.get(ref["path"]) != ref["sha256"] for ref in update["evidence"])):
        raise ValueError("PACKAGE_MIGRATION_RETAINED_HARNESS_SOURCE_DIFFERS")
    for path in spec.owned_paths:
        owners = {other["object_id"] for other in document["namespace"]["objects"]
                  if "file:" + path in other["surfaces"]
                  or any(surface.split(":", 2)[1:2] == [path] for surface in other["surfaces"])}
        if owners != {spec.object_id}:
            raise ValueError("PACKAGE_MIGRATION_PROTECTED_HARNESS_SOURCE_SCOPE_DIFFERS")
    return deepcopy(row)


def _protected_harness_compiler_row(document: object, files: object, spec: object) -> dict:
    """Preserve a separately reviewed current instance; never generate payload45."""
    if type(document) is not dict or type(files) is not dict:
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_HARNESS_CONTEXT_REQUIRED")
    context = package_semantic_ownership._protected_harness_source_context(spec, document)
    row = context["row"]
    if not pending_carry._harness_owner_current_matches(row, spec, document, files):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_HARNESS_CURRENT_SCOPE_REQUIRED")
    rows = context["namespace"]["objects"]
    for path in spec.owned_paths:
        owners = {item.get("object_id") for item in rows for surface in item.get("surfaces", [])
                  if type(surface) is str and ":" in surface and surface.split(":", 2)[1] == path}
        if owners != {spec.object_id}:
            raise ValueError("PACKAGE_MIGRATION_PROTECTED_HARNESS_SOURCE_SCOPE_DIFFERS")
    return deepcopy(row)


def _require_protected_harness_compiler_preservation(before: dict, after: dict, files: dict[str, str], spec: object) -> None:
    """An ordinary migration grants no answer, launch or owner-review authority."""
    expected = _protected_harness_compiler_row(before, files, spec)
    actual = _protected_harness_compiler_row(after, files, spec)
    if canonical_bytes(expected) != canonical_bytes(actual):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_HARNESS_REVIEW_REQUIRED")
    old_updates = [row for row in before.get("representation_updates", []) if row.get("object_id") == spec.object_id]
    new_updates = [row for row in after.get("representation_updates", []) if row.get("object_id") == spec.object_id]
    if canonical_bytes(new_updates) != canonical_bytes(old_updates):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_HARNESS_UPDATE_REVIEW_REQUIRED")


def _protected_graph_systems_review_input(root: Path, row: dict, observed: dict, registry: dict) -> dict:
    """Defer only exact compiled demand while GRAPH's independent source review runs."""
    owner = "vstd-package-graph"
    review = package_original_review_systems._REVIEWS[owner]
    kinds = {kind for kind in package_original_review_systems.REVIEW_KINDS
             if package_original_review_systems._basis(review, kind) != "APPLIES"}
    seed = {**row, "obligations": {}}
    _apply_documented_obligation_bindings(root, {owner: seed}, observed, registry)
    expected = {name: cell for name, cell in seed["obligations"].items() if name.split("-", 1)[0] in kinds}
    deferred = {name: cell for name, cell in row["obligations"].items() if name.split("-", 1)[0] in kinds}
    if deferred != expected:
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_DOCUMENTED_BINDING_DIFFERS")
    return {**row, "obligations": {name: cell for name, cell in row["obligations"].items() if name not in deferred}}


def _protected_graph_compiler_row(document: object, files: object, spec: object) -> dict:
    """Require complete current context before compiling the protected GRAPH.

    The returned value is a copy of selected evidence, not a role template.
    Exact current source-audit pins, the full typed adapter, profile/update and
    exclusive declared source scope are necessary; a reason token is not proof.
    """
    from verifier.runtime import package_original_kind_catalog_retained as retained

    if type(document) is not dict or type(files) is not dict:
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_CONTEXT_REQUIRED")
    registered = {item.object_id: item for item in package_semantic_ownership.REVIEWED_RETAINED_OWNER_SPECS}
    if (getattr(spec, "object_id", None) != "vstd-package-graph"
            or registered.get("vstd-package-graph") != spec):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_SOURCE_SPEC_DIFFERS")
    namespace = document.get("namespace")
    rows = namespace.get("objects") if type(namespace) is dict else None
    if type(rows) is not list or any(type(row) is not dict for row in rows):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_CONTEXT_REQUIRED")
    selected = [row for row in rows if row.get("object_id") == spec.object_id]
    if len(selected) != 1:
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_CURRENT_SCOPE_REQUIRED")
    audits = [row for row in retained.CURRENT_OWNER_ORIGINAL_KIND_AUDITS if row.object_id == spec.object_id]
    if (len(audits) != 1 or tuple(audits[0].expected_owned_paths) != tuple(spec.owned_paths)
            or len(audits[0].source_sha256) != len(spec.owned_paths)
            or any(files.get(path) != pin for path, pin in zip(spec.owned_paths, audits[0].source_sha256))):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_CURRENT_SOURCE_DIFFERS")
    if not pending_carry._graph_owner_current_matches(selected[0], spec, document, files):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_CURRENT_SCOPE_REQUIRED")
    for path in spec.owned_paths:
        owners = set()
        for row in rows:
            surfaces = row.get("surfaces")
            if type(surfaces) is not list or any(type(surface) is not str for surface in surfaces):
                raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_SOURCE_SCOPE_DIFFERS")
            if any(":" in surface and surface.split(":", 2)[1] == path for surface in surfaces):
                owners.add(row.get("object_id"))
        if owners != {spec.object_id}:
            raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_SOURCE_SCOPE_DIFFERS")
    return deepcopy(selected[0])


def _qualify_protected_graph_semantic_profile(
    root: Path, before: dict, after: dict, files: dict[str, str],
    source_deltas: list[dict[str, Any]],
) -> None:
    """Bind a recorded COMPLETE profile change to both row sets and current source."""
    from verifier.runtime import package_manifest_refresh as refresh

    prior_rows = before["namespace"]["objects"]
    final_rows = after["namespace"]["objects"]
    owner = "vstd-package-graph"
    prior = next(row for row in prior_rows if row["object_id"] == owner)["payload"]["source_semantic_profile"]
    current = next(row for row in final_rows if row["object_id"] == owner)["payload"]["source_semantic_profile"]
    if any(profile.get("schema_version") != pending_carry.COMPLETE_SCHEMA for profile in (prior, current)):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_PROFILE_KIND_DIFFERS")
    pending_carry.inspect_profile(prior, prior_rows)
    pending_carry.inspect_profile(current, final_rows)
    prior_baseline = pending_carry.baseline_profile(prior)
    if source_deltas != refresh._source_semantic_deltas(root, prior_baseline):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_PROFILE_SOURCE_REVIEW_DIFFERS")
    indexed = {row["object_id"]: row for row in final_rows}
    if len(indexed) != len(final_rows):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_PROFILE_OWNER_DUPLICATED")
    for row in final_rows:
        for group in ("classification", "obligations"):
            for cell in row[group].values():
                for item in cell.get("evidence", []):
                    path = item["path"]
                    if path not in files or files[path] != item["sha256"]:
                        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_PROFILE_EVIDENCE_DIFFERS")
    if current != source_semantic_profile(root, indexed):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_PROFILE_SOURCE_DIFFERS")


def _require_protected_graph_compiler_preservation(
    before: dict, after: dict, files: dict[str, str], spec: object, *, refresh_root: Path | None = None,
    source_review_deltas: list[dict[str, Any]] | None = None,
) -> None:
    """Preserve reviewed GRAPH content across a separately selected source refresh."""
    expected = _protected_graph_compiler_row(before, files, spec)
    actual = _protected_graph_compiler_row(after, files, spec)
    identifier = expected["object_id"]
    old_updates = [row for row in before.get("representation_updates", []) if row.get("object_id") == identifier]
    new_updates = [row for row in after.get("representation_updates", []) if row.get("object_id") == identifier]
    if len(old_updates) != 1 or len(new_updates) != 1:
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_UPDATE_REVIEW_REQUIRED")
    if refresh_root is not None:
        coordinate, _ = source_refresh_coordinate(refresh_root)
        if actual["payload"].get("source_refresh_coordinate") != coordinate:
            raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_SOURCE_COORDINATE_DIFFERS")
        if (source_review_deltas is not None
                and actual["payload"]["source_semantic_profile"] != expected["payload"]["source_semantic_profile"]):
            _qualify_protected_graph_semantic_profile(refresh_root, before, after, files, source_review_deltas)
            actual["payload"]["source_semantic_profile"] = expected["payload"]["source_semantic_profile"]
        # Both typed contexts already verified their own selected object digest.
        # Compare the rest of the reviewed graph and representation update byte for byte.
        actual["payload"]["source_refresh_coordinate"] = expected["payload"]["source_refresh_coordinate"]
        new_updates = [{**new_updates[0], "current_object_digest": old_updates[0]["current_object_digest"]}]
    if canonical_bytes(expected) != canonical_bytes(actual):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_REVIEW_REQUIRED")
    if canonical_bytes(new_updates) != canonical_bytes(old_updates):
        raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_UPDATE_REVIEW_REQUIRED")


def _reviewed_retained_owner_scope_installed(rows: object, spec: object, *, namespace_document: dict | None = None, files: dict[str, str] | None = None) -> bool:
    """Recognize only exact registered current scopes with unique path owners."""
    reviewed = {item.object_id: item for item in package_semantic_ownership.REVIEWED_RETAINED_OWNER_SPECS}
    if reviewed.get(getattr(spec, "object_id", None)) != spec or type(rows) is not list:
        return False
    if spec.object_id == "vstd-harness":
        try:
            context = package_semantic_ownership._protected_harness_source_context(spec, namespace_document)
            raw_rows = namespace_document["namespace"]["objects"]
            if rows != raw_rows and rows != context["namespace"]["objects"]:
                return False
            _protected_harness_compiler_row(namespace_document, files, spec)
            return True
        except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
            return False
    if any(type(row) is not dict or type(row.get("object_id")) is not str
           or type(row.get("surfaces")) is not list
           or any(type(surface) is not str for surface in row["surfaces"]) for row in rows):
        return False
    selected = [row for row in rows if row["object_id"] == spec.object_id]
    if len(selected) != 1:
        return False
    row = selected[0]
    if spec.object_id == "vstd-package-graph":
        try:
            if type(namespace_document) is not dict or rows != namespace_document.get("namespace", {}).get("objects"):
                return False
            _protected_graph_compiler_row(namespace_document, files, spec)
            return True
        except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
            return False
    try:
        stored_specializations = package_semantic_ownership._reviewed_stored_specializations(spec)
    except (KeyError, TypeError, ValueError):
        return False
    surfaces = row["surfaces"]
    expected_surfaces = dict(package_semantic_ownership.REVIEWED_RETAINED_OWNER_SURFACES).get(spec.object_id)
    if (tuple(surfaces) != expected_surfaces
            or len(surfaces) != len(set(surfaces)) or any(":" not in surface for surface in surfaces)
            or row.get("kind") != spec.primary_kind
            # The reviewed migration serializes the same registered roles in sorted order.
            or row.get("specializations") not in (list(stored_specializations), sorted(stored_specializations))
            or row.get("payload") != {"representation_role": spec.representation_role}
            or row.get("operands") != {role: list(targets) for role, targets in spec.operands}
            or row.get("reason") != spec.necessity_reason + " Boundary: " + spec.consequence_boundary
            or {surface[5:] for surface in surfaces if surface.startswith("file:")} != set(spec.owned_paths)
            or {surface.split(":", 2)[1] for surface in surfaces} != set(spec.owned_paths)):
        return False
    return all({item["object_id"] for item in rows for surface in item["surfaces"]
                if ":" in surface and surface.split(":", 2)[1] == path} == {spec.object_id}
               for path in spec.owned_paths)


# The selected compiler adds one observed role to each of these two complete
# predecessors. Exact row commitments prevent another same-ID row from
# borrowing the transition; surface, kind, payload and operand checks remain.
_SCRIPT_ROLE_PREDECESSORS = {
    "vstd-self-polish-case-materializer": "sha256:cb73b96fb42a822ebfea165826eeaeef5b43ca2b90062f7e98e7b838b06e0fdd",
    "vstd-self-polish-native-case-corpus": "sha256:5df128b523525436cccbbcb532dfa611c0ec656fb4b9cab90b1477694b8c08c6",
}


def _installed_semantic_catalog_ids(
    rows: object,
    specs_by_id: dict[str, object],
    *,
    permit_stale_reason: bool = False,
    namespace_document: dict | None = None,
    files: dict[str, str] | None = None,
) -> set[str]:
    """Return IDs that prove installation, not legacy same-ID occupancy."""

    if type(rows) is not list:
        return set()
    installed: set[str] = set()
    for row in rows:
        if type(row) is not dict:
            continue
        object_id = row.get("object_id")
        spec = specs_by_id.get(object_id)
        if spec is None:
            continue
        if object_id in {"vstd-package-graph", "vstd-harness"}:
            # A role/reason token or stale-reason flag never clears this branch.
            if _reviewed_retained_owner_scope_installed(rows, spec, namespace_document=namespace_document, files=files):
                installed.add(object_id)
            continue
        specializations = row.get("specializations")
        if type(specializations) is not list or any(
            type(kind) is not str for kind in specializations
        ):
            continue
        surfaces = row.get("surfaces")
        if type(surfaces) is not list or any(
            type(surface) is not str for surface in surfaces
        ):
            continue
        surface_paths: set[str] = set()
        for surface in surfaces:
            if surface.startswith("file:"):
                surface_paths.add(surface.removeprefix("file:"))
            elif ":" in surface:
                surface_paths.add(surface.split(":", 2)[1])
            else:
                surface_paths.clear()
                break
        current_payload = {"representation_role": spec.representation_role}
        prior_role = _PRE_APPLICABILITY_REPRESENTATION_ROLES.get(object_id)
        accepted_payloads = [current_payload]
        if prior_role is not None:
            accepted_payloads.append({"representation_role": prior_role})
        required_paths = set(spec.owned_paths) - set(
            _PRE_APPLICABILITY_MISSING_OWNED_PATHS.get(object_id, ())
        )
        if (
            row.get("kind") == spec.primary_kind
            and (set(spec.specializations) <= set(specializations)
                 or (object_id in _SCRIPT_ROLE_PREDECESSORS
                     and value_digest(row) == _SCRIPT_ROLE_PREDECESSORS[object_id]))
            and row.get("payload") in accepted_payloads
            and (
                permit_stale_reason
                or row.get("reason")
                == spec.necessity_reason
                + " Boundary: "
                + spec.consequence_boundary
            )
            and row.get("operands")
            == {role: list(targets) for role, targets in spec.operands}
            # The exact install validator later limits any extra path to a
            # catalog-pending legacy fallback. Recovery only establishes that
            # this row owns its complete source denominator; it cannot authorize
            # a missing required path.
            and required_paths <= surface_paths
        ):
            installed.add(object_id)
    return installed

# The language extension is a closed package boundary.  Enumerating every
# current file here makes a new or omitted worker a review event instead of
# letting an ``extensions/languages`` prefix silently widen HARNESS ownership.
_HARNESS_LANGUAGE_PATHS = (
    "extensions/languages/pyproject.toml",
    "extensions/languages/src/vstd_languages/__init__.py",
    "extensions/languages/src/vstd_languages/extended_batch_two.py",
    "extensions/languages/src/vstd_languages/extended_batch_three.py",
)

# This is a reviewed ownership boundary, not a filename heuristic. The base
# HARNESS object already exists in the retained 26-object package graph.
_HARNESS_PATHS = (
    "src/verifier/core/run.py",
    "src/verifier/core/run_support.py",
    "src/verifier/core/run_planning.py",
    "src/verifier/core/run_validation.py",
    "src/verifier/core/run_inspection.py",
    "src/verifier/core/run_reproduction.py",
    "src/verifier/core/run_impact.py",
    "src/verifier/core/run_process_observation.py",
    "src/verifier/core/owned_process.py",
    "src/verifier/runtime/language_runners.py",
    "src/verifier/runtime/package_harness_applicability.py",
    *_HARNESS_LANGUAGE_PATHS,
)

# A LEDGER refutation must cover the entire reviewed HARNESS source boundary,
# including the two retained certificate checkers that were already owned by
# HARNESS before the launch surfaces moved here.  The narrower TRANSACTION set
# names only sources that launch/relaunch subjects, publish receipts, or state
# the parent-observation limit used by those effect paths.
_HARNESS_LEDGER_REVIEW_PATHS = (
    "src/verifier/domains/harness.py",
    "src/verifier/domains/contracts/harness_checks.py",
    "src/verifier/domains/contracts/harness_gap_boundary.py",
    *_HARNESS_PATHS,
)

_HARNESS_TRANSACTION_PATHS = (
    "src/verifier/core/run.py",
    "src/verifier/core/run_reproduction.py",
    "src/verifier/core/run_process_observation.py",
    "src/verifier/core/owned_process.py",
    "src/verifier/runtime/language_runners.py",
    "extensions/languages/src/vstd_languages/__init__.py",
    "extensions/languages/src/vstd_languages/extended_batch_two.py",
    "extensions/languages/src/vstd_languages/extended_batch_three.py",
)

# These core mechanisms have narrower semantic owners in the audited ownership
# catalog.  The constants are repeated here so routing remains explicit even in
# the synthetic migration fixtures that do not activate that catalog.
_CORE_PROVENANCE_PATHS = ("src/verifier/core/provenance.py",)
_CORE_RECEIPT_PATHS = ("src/verifier/core/receipt.py",)
_CORE_EXECUTOR_PATHS = (
    "src/verifier/core/artifact_delegation.py",
    "src/verifier/core/certification_mechanisms.py",
    "src/verifier/core/depth.py",
    "src/verifier/core/evidence.py",
    "src/verifier/core/grounded_certification.py",
    "src/verifier/core/profile_obligations.py",
    "src/verifier/core/translation.py",
    "src/verifier/core/witness.py",
)
# These pure modules also need a path-owned child: refuting consequence roles
# on their bytes cannot refute the broad VERIFIER catch-all that owns runtime
# and domain execution code too.  Keep the denominator explicit so new core
# source fails closed until assigned to one reviewed child.
_VERIFIER_CORE_PATHS = (
    "src/verifier/core/certificate.py",
    "src/verifier/core/checker.py",
    "src/verifier/core/contextual_namespace.py",
    "src/verifier/core/geometry.py",
    "src/verifier/core/geometry_io.py",
    "src/verifier/core/grounding.py",
    "src/verifier/core/kernel.py",
    "src/verifier/core/namespace.py",
    "src/verifier/core/platform_comparison.py",
    "src/verifier/core/refutation.py",
    "src/verifier/core/reproducibility.py",
    "src/verifier/core/signature_keys.py",
)
_CORE_SEMANTIC_PATHS = (
    *_CORE_EXECUTOR_PATHS,
    *_CORE_PROVENANCE_PATHS,
    *_CORE_RECEIPT_PATHS,
    *_VERIFIER_CORE_PATHS,
)

# These modules are the shipped implementations of already-retained package
# objects.  Their ownership is semantic and reviewed path-by-path: a nearby
# helper such as ``domains/common.py`` remains generic unless it receives its
# own review.  Keeping this table explicit prevents a filename heuristic from
# silently reassigning a future module or hiding a domain implementation in the
# catch-all OBJECT row.
_DOMAIN_IMPLEMENTATION_KINDS = {
    "src/verifier/domains/actor.py": "ACTOR",
    "src/verifier/domains/agent.py": "AGENT",
    "src/verifier/domains/bench.py": "BENCH",
    "src/verifier/domains/bot.py": "BOT",
    "src/verifier/domains/collective.py": "COLLECTIVE",
    "src/verifier/domains/data.py": "DATA",
    "src/verifier/domains/env.py": "ENV",
    "src/verifier/domains/hardware.py": "HARDWARE",
    "src/verifier/domains/harness.py": "HARNESS",
    "src/verifier/domains/human.py": "HUMAN",
    "src/verifier/domains/identity.py": "IDENTITY",
    "src/verifier/domains/model.py": "MODEL",
    "src/verifier/domains/owner.py": "OWNER",
    "src/verifier/domains/role.py": "ROLE",
    "src/verifier/domains/sim.py": "SIM",
    "src/verifier/domains/token.py": "TOKEN",
    "src/verifier/domains/train.py": "TRAIN",
    "src/verifier/domains/verifier.py": "VERIFIER",
    "src/verifier/domains/verifier_bootstrap.py": "VERIFIER",
}

# These domain modules retain their historical owner until the semantic catalog
# is explicitly installed.  They are intentionally excluded from the reserved
# set so an audited path-owned child can supersede the fallback without a
# duplicate-owner exception.
_SEMANTIC_DOMAIN_FALLBACK_KINDS = {
    "src/verifier/domains/verifier_execution.py": "VERIFIER",
}

_HARNESS_LEDGER_OBLIGATIONS = (
    "LEDGER-0.1-authoritative-history",
    "LEDGER-0.2-accounting-invariants",
    "LEDGER-0.3-correction-and-recovery",
)

# These exact sources already had complete reviews on broad catch-all owners
# before source-specific semantic ownership existed. Once the exact child is
# installed and independently reviewed, the old answer must be retired
# explicitly. It cannot move silently, remain on an owner that no longer owns
# the source, or become a blanket refutation of that broad owner's other files.
_REVIEW_TRANSFERS = (
    (
        "vstd-package-object",
        "vstd-dataset-provenance-policy",
        "POLICY",
        "src/verifier/data/policy.py",
    ),
    (
        "verifier-core-self",
        "vstd-package-worker-exchange",
        "PROTOCOL",
        "src/verifier/runtime/package_execution.py",
    ),
)


def _append_existing_evidence(
    target: list[dict[str, str]], references: list[dict[str, str]]
) -> None:
    """Move selected references without refreshing or inventing their bytes."""
    by_path = {reference["path"]: reference["sha256"] for reference in target}
    for reference in references:
        path, digest = reference["path"], reference["sha256"]
        if path in by_path and by_path[path] != digest:
            raise ValueError("PACKAGE_MIGRATION_HARNESS_EVIDENCE_CONFLICT")
        if path not in by_path:
            target.append(deepcopy(reference))
            by_path[path] = digest


def _rehome_unresolved_candidate_evidence(
    rows: dict[str, dict],
    previous: dict[str, dict],
    observed: dict,
    owners_by_path: dict[str, str],
) -> None:
    """Follow corrected ownership without treating movement as semantic review.

    Only unanswered classification references and blank obligation candidates
    move.  A reviewed answer remains byte-for-byte on its prior object, where
    the ordinary ownership binding check makes the required re-review visible.
    """
    surfaces_by_path: dict[str, set[str]] = {}
    for surface in observed["surfaces"]:
        if surface["path"] in owners_by_path:
            surfaces_by_path.setdefault(surface["path"], set()).add(
                surface["surface_id"]
            )
    for path, target_id in sorted(owners_by_path.items()):
        selected_surfaces = surfaces_by_path.get(path, set())
        if not selected_surfaces:
            continue
        prior_owners = [
            identifier
            for identifier, row in previous.items()
            if identifier != target_id
            and selected_surfaces.intersection(row["surfaces"])
        ]
        target = rows[target_id]
        for identifier in prior_owners:
            source = rows[identifier]
            for kind, decision in source["classification"].items():
                target_decision = target["classification"].get(kind)
                if (
                    decision is not None
                    and decision["status"] == "UNRESOLVED"
                    and target_decision is not None
                    and target_decision["status"] == "UNRESOLVED"
                ):
                    moved = [
                        reference
                        for reference in decision["evidence"]
                        if reference["path"] == path
                    ]
                    _append_existing_evidence(target_decision["evidence"], moved)
                    decision["evidence"] = [
                        reference
                        for reference in decision["evidence"]
                        if reference["path"] != path
                    ]
                for name, binding in source["obligations"].items():
                    if not name.startswith(kind + "-"):
                        continue
                    if binding.get("reason") or any(binding["declaration"].values()):
                        continue
                    moved = [
                        reference
                        for reference in binding["evidence"]
                        if reference["path"] == path
                    ]
                    if not moved:
                        continue
                    target_binding = target["obligations"].get(name)
                    if target_binding is None:
                        # A prior candidate can remain material even when current
                        # source hints no longer regenerate its obligation set.
                        # Create only the same unanswered question before moving
                        # its selected evidence; never infer applicability or an
                        # answer from ownership.
                        target_binding = deepcopy(binding)
                        target_binding["evidence"] = []
                        target["obligations"][name] = target_binding
                    if target_binding.get("reason") or any(
                        target_binding["declaration"].values()
                    ):
                        # A separately reviewed target cannot silently absorb or
                        # erase another object's still-unanswered evidence.
                        continue
                    _append_existing_evidence(target_binding["evidence"], moved)
                    binding["evidence"] = [
                        reference
                        for reference in binding["evidence"]
                        if reference["path"] != path
                    ]


def _retire_transferred_reviews(
    rows: dict[str, dict], files: dict[str, str], registry: dict
) -> None:
    """Retire old-owner answers only after the exact child is fully reviewed.

    The broad owner returns to an unanswered question because the remaining
    owned sources have not yet been reviewed as a whole. The obligation stays
    present and blank; the complete child answer carries the transferred
    source's semantics. The operation is deterministic and idempotent.
    """
    canonical = (
        "Migration retains this applicability question. Static ownership alone "
        "cannot refute a {kind} role."
    )
    draft = deepcopy(rows)
    for parent_id, child_id, kind, path in _REVIEW_TRANSFERS:
        if child_id not in draft:
            continue
        if parent_id not in draft:
            raise ValueError("PACKAGE_MIGRATION_REVIEW_TRANSFER_OBJECT_MISSING")
        parent, child = draft[parent_id], draft[child_id]
        digest = files.get(path)
        if digest is None:
            raise ValueError("PACKAGE_MIGRATION_REVIEW_TRANSFER_SOURCE_MISSING")
        parent_paths = {
            surface.removeprefix("file:")
            for surface in parent["surfaces"]
            if surface.startswith("file:")
        }
        child_paths = {
            surface.removeprefix("file:")
            for surface in child["surfaces"]
            if surface.startswith("file:")
        }
        if path in parent_paths or path not in child_paths:
            raise ValueError("PACKAGE_MIGRATION_REVIEW_TRANSFER_OWNERSHIP_DIFFERS")

        expected_obligations = {
            obligation["id"]: tuple(obligation["declaration_fields"])
            for obligation in namespace_contracts.requirements_for(registry, (kind,))
            if obligation["kind"] == kind
        }
        child_decision = child["classification"].get(kind)
        if (
            not isinstance(child_decision, dict)
            or child_decision.get("status") != "APPLIES"
            or not child_decision.get("reason", "").strip()
            or not any(
                reference.get("path") == path and reference.get("sha256") == digest
                for reference in child_decision.get("evidence", [])
            )
        ):
            raise ValueError("PACKAGE_MIGRATION_REVIEW_TRANSFER_CHILD_INCOMPLETE")
        for obligation_id, fields in expected_obligations.items():
            binding = child["obligations"].get(obligation_id)
            if (
                not isinstance(binding, dict)
                or not binding.get("reason", "").strip()
                or set(binding.get("declaration", {})) != set(fields)
                or not all(
                    isinstance(value, str) and value.strip()
                    for value in binding["declaration"].values()
                )
                or not binding.get("evidence")
                or any(
                    files.get(reference.get("path")) != reference.get("sha256")
                    or reference.get("path") not in child_paths
                    for reference in binding["evidence"]
                )
            ):
                raise ValueError(
                    "PACKAGE_MIGRATION_REVIEW_TRANSFER_CHILD_OBLIGATION_INCOMPLETE"
                )

        parent_decision = parent["classification"].get(kind)
        independently_reviewed = (
            isinstance(parent_decision, dict)
            and parent_decision.get("status") in {"APPLIES", "DOES_NOT_APPLY"}
            and bool(parent_decision.get("reason", "").strip())
            and bool(parent_decision.get("evidence"))
            and all(
                reference.get("path") in parent_paths
                and reference.get("path") != path
                and files.get(reference.get("path")) == reference.get("sha256")
                for reference in parent_decision["evidence"]
            )
        )
        if independently_reviewed:
            for obligation_id, fields in expected_obligations.items():
                binding = parent["obligations"].get(obligation_id)
                if (
                    not isinstance(binding, dict)
                    or not binding.get("reason", "").strip()
                    or set(binding.get("declaration", {})) != set(fields)
                    or not all(
                        isinstance(value, str) and value.strip()
                        for value in binding["declaration"].values()
                    )
                    or not binding.get("evidence")
                    or any(
                        reference.get("path") not in parent_paths
                        or reference.get("path") == path
                        or files.get(reference.get("path"))
                        != reference.get("sha256")
                        for reference in binding["evidence"]
                    )
                ):
                    raise ValueError(
                        "PACKAGE_MIGRATION_REVIEW_TRANSFER_PARENT_INDEPENDENT_INCOMPLETE"
                    )
            continue
        blank = (
            isinstance(parent_decision, dict)
            and parent_decision.get("status") == "UNRESOLVED"
            and parent_decision.get("reason") == canonical.format(kind=kind)
            and parent_decision.get("evidence") == []
        )
        if not blank:
            if (
                not isinstance(parent_decision, dict)
                or parent_decision.get("status") != "APPLIES"
                or not parent_decision.get("reason", "").strip()
                or parent_decision.get("evidence") != [{"path": path, "sha256": digest}]
            ):
                raise ValueError("PACKAGE_MIGRATION_REVIEW_TRANSFER_PARENT_DIFFERS")
            for obligation_id, fields in expected_obligations.items():
                binding = parent["obligations"].get(obligation_id)
                if (
                    not isinstance(binding, dict)
                    or not binding.get("reason", "").strip()
                    or set(binding.get("declaration", {})) != set(fields)
                    or not all(
                        isinstance(value, str) and value.strip()
                        for value in binding["declaration"].values()
                    )
                    or binding.get("evidence") != [{"path": path, "sha256": digest}]
                ):
                    raise ValueError(
                        "PACKAGE_MIGRATION_REVIEW_TRANSFER_PARENT_OBLIGATION_DIFFERS"
                    )
            parent_decision.update(
                status="UNRESOLVED",
                reason=canonical.format(kind=kind),
                evidence=[],
            )

        for obligation_id, fields in expected_obligations.items():
            binding = parent["obligations"].get(obligation_id)
            empty = {
                "reason": "",
                "evidence": [],
                "declaration": {field: "" for field in fields},
            }
            if blank and binding != empty:
                raise ValueError("PACKAGE_MIGRATION_REVIEW_TRANSFER_NOT_IDEMPOTENT")
            parent["obligations"][obligation_id] = empty
    rows.clear()
    rows.update(draft)


def _rehome_harness_candidate_evidence(
    rows: dict[str, dict], previous: dict[str, dict], observed: dict, harness_id: str
) -> None:
    """Compatibility wrapper for the reviewed HARNESS ownership boundary."""
    _rehome_unresolved_candidate_evidence(
        rows, previous, observed, {path: harness_id for path in _HARNESS_PATHS}
    )


def _owned_current_evidence(
    root: Path,
    row: dict,
    files: dict[str, str],
    paths: tuple[str, ...],
    error_prefix: str,
) -> list[dict[str, str]]:
    """Bind reviewed declarations to current bytes on their declared owner."""
    owned = set(row["surfaces"])
    evidence = []
    for path in paths:
        if "file:" + path not in owned:
            raise ValueError(error_prefix + "_OWNERSHIP_DIFFERS")
        try:
            digest = bytes_digest((root / path).read_bytes())
        except OSError as exc:
            raise ValueError(error_prefix + "_SOURCE_UNAVAILABLE") from exc
        if files.get(path) != digest:
            raise ValueError(error_prefix + "_SOURCE_DIFFERS")
        evidence.append({"path": path, "sha256": digest})
    return evidence


def _review_decision_conflicts(
    previous: dict, selected: dict, *, refresh_reviewed: bool
) -> bool:
    """Allow an explicit review refresh without erasing a contrary decision."""
    if previous["status"] == "UNRESOLVED" or previous == selected:
        return False
    return not (
        refresh_reviewed and previous["status"] == selected["status"]
    )


def _review_binding_conflicts(
    previous: dict | None, selected: dict, *, refresh_reviewed: bool
) -> bool:
    """Replace only the exact binding selected for a requested review refresh."""
    if not previous or not (
        previous["reason"] or any(previous["declaration"].values())
    ):
        return False
    return previous != selected and not refresh_reviewed


def _upsert_execution_check(
    checks: list[dict], selected: dict, *, refresh_reviewed: bool
) -> None:
    """Refresh one exact mechanism selection; duplicates remain a hard conflict."""
    indexes = [
        index
        for index, check in enumerate(checks)
        if (check["object_id"], check["mechanism"])
        == (selected["object_id"], selected["mechanism"])
    ]
    if len(indexes) > 1:
        raise ValueError("PACKAGE_MIGRATION_EXECUTION_SELECTION_CONFLICT")
    if not indexes:
        checks.append(selected)
        return
    index = indexes[0]
    if checks[index] == selected:
        return
    if not refresh_reviewed:
        raise ValueError("PACKAGE_MIGRATION_EXECUTION_SELECTION_CONFLICT")
    checks[index] = selected


def _canonical_review_selection(
    root: Path,
    row: dict,
    files: dict[str, str],
    review_module: object,
    kind: str,
    error_prefix: str,
    *,
    refresh_reviewed: bool,
) -> dict:
    """Select one role from its installed semantic review, never duplicate it.

    The source-review module owns applicability reasons, evidence denominators,
    and Tier-0 declarations.  A mechanism selector owns only the separate
    execution-check reason and evidence.  Keeping those authorities distinct
    prevents a narrower executable specimen from silently rewriting repository
    admission semantics.
    """

    review_document = review_module.review_document()
    review = review_document.get(row["object_id"])
    if type(review) is not dict or review.get("primary_kind") != row.get("kind"):
        raise ValueError(error_prefix + "_REVIEW_OWNER_DIFFERS")
    expected = review.get("classification", {}).get(kind)
    if (
        type(expected) is not dict
        or expected.get("status") not in {"APPLIES", "DOES_NOT_APPLY"}
        or type(expected.get("reason")) is not str
        or not expected["reason"].strip()
        or type(expected.get("evidence_paths")) is not list
        or any(type(path) is not str for path in expected["evidence_paths"])
        or len(expected["evidence_paths"]) != len(set(expected["evidence_paths"]))
    ):
        raise ValueError(error_prefix + "_REVIEW_INVALID")
    paths = tuple(expected["evidence_paths"])
    if row.get("object_id") == "vstd-harness":
        required_paths = {
            "LEDGER": _HARNESS_LEDGER_REVIEW_PATHS,
            "TRANSACTION": _HARNESS_TRANSACTION_PATHS,
        }.get(kind)
        if required_paths is not None and (
            len(paths) != len(required_paths) or set(paths) != set(required_paths)
        ):
            # A negative LEDGER answer is valid only over every HARNESS-owned
            # source.  TRANSACTION is narrower, but it must still cover every
            # reviewed launch, relaunch, and result-publication implementation.
            raise ValueError(error_prefix + "_EVIDENCE_DENOMINATOR_DIFFERS")
    evidence = _owned_current_evidence(root, row, files, paths, error_prefix)
    decision = {
        "status": expected["status"],
        "reason": expected["reason"],
        "evidence": evidence,
    }
    previous_decision = row["classification"].get(kind)
    if previous_decision is not None and _review_decision_conflicts(
        previous_decision, decision, refresh_reviewed=refresh_reviewed
    ):
        raise ValueError(error_prefix + "_DECISION_CONFLICT")

    declarations = {
        obligation_id: deepcopy(answers)
        for obligation_id, answers in review.get("declarations", {}).items()
        if obligation_id.startswith(kind + "-")
    }
    if decision["status"] == "APPLIES" and not declarations:
        raise ValueError(error_prefix + "_REVIEW_INVALID")
    if decision["status"] == "DOES_NOT_APPLY" and declarations:
        raise ValueError(error_prefix + "_REVIEW_INVALID")

    bindings: dict[str, dict] = {}
    for obligation_id, answers in declarations.items():
        selected = {
            "reason": (
                decision["reason"]
                + " This Tier-0 declaration names the boundary only; mechanism "
                "execution and higher-tier semantic fulfillment remain unestablished."
            ),
            "evidence": deepcopy(evidence),
            "declaration": answers,
        }
        previous = row["obligations"].get(obligation_id)
        if (
            type(previous) is dict
            and type(previous.get("reason")) is str
            and previous["reason"].strip()
            and previous.get("evidence") == evidence
            and previous.get("declaration") == answers
        ):
            # Obligation reasons are feature-near explanations, not a second
            # declaration authority. Preserve a complete canonical binding.
            selected = deepcopy(previous)
        elif _review_binding_conflicts(
            previous, selected, refresh_reviewed=refresh_reviewed
        ):
            raise ValueError(error_prefix + "_DECLARATION_CONFLICT")
        bindings[obligation_id] = selected

    remove_obligations: list[str] = []
    if decision["status"] == "DOES_NOT_APPLY":
        for obligation_id, binding in row["obligations"].items():
            if not obligation_id.startswith(kind + "-"):
                continue
            reason = binding.get("reason") if type(binding) is dict else None
            declaration = (
                binding.get("declaration") if type(binding) is dict else None
            )
            populated = (
                type(binding) is not dict
                or type(reason) is not str
                or bool(reason.strip())
                or bool(binding.get("evidence"))
                or type(declaration) is not dict
                or any(declaration.values())
            )
            if populated and not refresh_reviewed:
                raise ValueError(error_prefix + "_DECLARATION_CONFLICT")
            remove_obligations.append(obligation_id)

    return {
        "decision": decision,
        "bindings": bindings,
        "remove_obligations": remove_obligations,
    }


def _select_harness_financial_classification(
    root: Path,
    row: dict,
    files: dict[str, str],
    *,
    refresh_reviewed: bool = False,
) -> None:
    """Apply the HARNESS financial decisions from their installed review."""

    ledger = _canonical_review_selection(
        root,
        row,
        files,
        package_namespace_review,
        "LEDGER",
        "PACKAGE_MIGRATION_HARNESS_LEDGER",
        refresh_reviewed=refresh_reviewed,
    )
    transaction = _canonical_review_selection(
        root,
        row,
        files,
        package_namespace_review,
        "TRANSACTION",
        "PACKAGE_MIGRATION_HARNESS_TRANSACTION",
        refresh_reviewed=refresh_reviewed,
    )
    if "LEDGER" in row["specializations"] or row["kind"] == "LEDGER":
        raise ValueError("PACKAGE_MIGRATION_HARNESS_LEDGER_LABEL_CONFLICT")
    row["classification"]["LEDGER"] = ledger["decision"]
    row["classification"]["TRANSACTION"] = transaction["decision"]
    for name in ledger["remove_obligations"]:
        row["obligations"].pop(name, None)
    row["obligations"].update(transaction["bindings"])
    if "TRANSACTION" not in row["specializations"]:
        row["specializations"].append("TRANSACTION")


_LEDGER_HISTORY_OWNER = "vstd-invocation-ledger"
_LEDGER_HISTORY_FAMILY = "LEDGER-0.1-authoritative-history"
_LEDGER_AUTHORITY_PRIOR_BINDING = "sha256:8864871d463d6baacc776ea5c09faeb0cb5d477c2219f7ac3ef5fcb645a3e9d4"
_LEDGER_AUTHORITY_CURRENT_BINDING = "sha256:19fedf0e575e8ea4b18bda98d8a726d9878e3e77969eb3441bb793fc331c65a7"
_LEDGER_AUTHORITY_ROLE = "sha256:f3bd7c8742a056789fca1ac6793692ab8825e8ffa727ca8c250528738bfddfb7"


def _reviewed_ledger_authority_rollover(root, previous, rows, files):
    """Regenerate one reviewed declaration from its exact owned source binding."""
    owner = _LEDGER_HISTORY_OWNER
    family = _LEDGER_HISTORY_FAMILY
    prior, current = previous.get(owner), rows.get(owner)
    if prior is None or current is None:
        return None
    binding = prior.get("obligations", {}).get(family)
    if value_digest(binding) != _LEDGER_AUTHORITY_PRIOR_BINDING:
        return None
    role = prior.get("classification", {}).get("LEDGER")
    if (value_digest(role) != _LEDGER_AUTHORITY_ROLE
            or current.get("classification", {}).get("LEDGER") != role
            or any(row.get("object_id") != owner or row.get("kind") != "LEDGER"
                   for row in (prior, current))):
        return None
    review = package_namespace_review._REVIEWS[owner]
    paths = set(review.owned_paths)
    if (any(package_namespace_review._owned_file_paths(row) != paths for row in (prior, current))
            or any(paths.intersection(package_namespace_review._owned_file_paths(row))
                   for namespace in (previous, rows)
                   for identifier, row in namespace.items() if identifier != owner)):
        return None
    exact = package_namespace_review._current_evidence(root, review.owned_paths, files, object_id=owner)
    if role.get("evidence") != exact or binding.get("evidence") != exact:
        return None
    declared = review.declarations[family]
    successor = {**binding, "declaration": {**binding["declaration"], "authority": declared["authority"]}}
    if (successor["declaration"] != declared
            or value_digest(successor) != _LEDGER_AUTHORITY_CURRENT_BINDING
            or current.get("obligations", {}).get(family) not in (binding, successor)):
        return None
    return successor


def reviewed_declarations(identifier: str) -> dict[str, dict[str, str]]:
    """Source-reviewed answers, not execution receipts or inferred correctness."""
    if identifier == "vstd-invocation-ledger":
        return {
            "LEDGER-0.1-authoritative-history": {
                "history": "SQLite issuance rows retain each consumed invocation and exact proposal bytes.",
                "state": "ledger_meta selects ledger_id, policy_domain and current policy_epoch; issuance retains consumption.",
                "ordering": "The local AUTOINCREMENT sequence orders accepted entries; host timestamps are observations, not time truth.",
                "authority": "A host-selected IssuerLedgerSelection configures one local ledger outside candidate input. The commissioned local-history probe requires a current kernel grant for ledger.append on the exact writer, ledger identity, policy domain and epoch, and proposal, followed by read-only replay of the committed row. External host identity and physical ledger uniqueness are NOT_ESTABLISHED.",
            },
            "LEDGER-0.2-accounting-invariants": {
                "units": "Integer invocation counts, retained-byte counts, sequences and policy epochs; no monetary units are represented.",
                "balance_rules": "Unique invocation_id consumption; MAX_INVOCATIONS and MAX_RETAINED_BYTES bound admitted state.",
                "rounding": "No rounding: integer bounds and exact proposal-byte digests are compared.",
                "sources_and_sinks": "Explicit provisioning creates the ledger; commit_issuance inserts once; policy epochs strictly advance. No deletion API is declared.",
            },
            "LEDGER-0.3-correction-and-recovery": {
                "corrections": "Advance the policy epoch to invalidate old selections; in-place correction of issuance records is not an offered operation.",
                "replay": "recheck_issuance_commit reads the same row; repeated consumption is refused.",
                "reconciliation": "Compare exact proposal, receipt, configured identity, epoch and mechanism digests with retained bytes.",
                "recovery": "Storage unavailability or uncertain commit returns UNKNOWN. Backup restoration and global uniqueness are not established.",
            },
            "TRANSACTION-0.1-effects-and-authority": {
                "effects": "Provision tables, insert one issuance, or advance the configured epoch in one local database.",
                "preconditions": "Validate host selection, exact proposal digest, epoch, uniqueness and resource bounds before commit.",
                "authorization": "Host provisioning and external issuer checks are prerequisites; this primitive does not authenticate an external authority channel.",
                "resources": "One configured local SQLite database and its journal; no network or distributed transaction.",
            },
            "TRANSACTION-0.2-commit-and-failure": {
                "commit": "BEGIN IMMEDIATE followed by COMMIT, with synchronous=FULL; construct the bounded receipt before commit.",
                "abort": "ROLLBACK the active transaction on an exception or known replay.",
                "finality": "A returned local commit receipt is not worldwide finality or public historical execution.",
                "partial_failure": "Cancellation, storage errors and uncertain commit remain UNKNOWN; the caller must recheck, not infer non-consumption.",
            },
            "TRANSACTION-0.3-retry-and-replay": {
                "duplicate_detection": "UNIQUE invocation_id plus an explicit existing-row check within the transaction.",
                "idempotency": "Repeated consumption is rejected, not issued again; read-only recheck is separate.",
                "retry_limits": "No automatic consumption retry; SQLite busy waiting is bounded by MAX_BUSY_SECONDS.",
                "replay": "Exact local row replay only, with current selection, policy epoch and mechanism binding.",
            },
        }
    if identifier == "vstd-manifest-write":
        return {
            "TRANSACTION-0.1-effects-and-authority": {
                "effects": "Template exclusive-create or explicit formatter replacement of the selected manifest file.",
                "preconditions": "Template refuses an existing target; formatter requires strict portable JSON and unchanged original bytes.",
                "authorization": "Explicit CLI invocation and local filesystem permissions; no publication or semantic admission authority.",
                "resources": "Selected manifest and same-directory unpublished temporary file.",
            },
            "TRANSACTION-0.2-commit-and-failure": {
                "commit": "Template writes through exclusive creation; formatter publishes via os.replace after a source-byte recheck.",
                "abort": "Exceptions propagate; formatter removes only its own unpublished temporary file.",
                "finality": "Filesystem publication only; no power-loss durability, cross-process lock or global atomicity guarantee is claimed.",
                "partial_failure": "Template write failure can leave a partial new file; a writer racing after the formatter recheck is not excluded by a lock.",
            },
            "TRANSACTION-0.3-retry-and-replay": {
                "duplicate_detection": "Exclusive create rejects duplicate template publication; formatting checks original bytes before replacement.",
                "idempotency": "Canonical formatting is content-idempotent; template creation is intentionally not repeated over an existing target.",
                "retry_limits": "No automatic retries or background replay.",
                "replay": "A fresh command rereads current input; prior success does not supply current admission evidence.",
            },
        }
    return {}


def _review_stage(
    name: str,
    apply: Any,
    root: str | Path,
    rows: dict[str, dict],
    files: dict[str, str],
    record_review_gaps: bool,
    review_gaps: list[dict[str, Any]] | None,
    *,
    reviewed: dict[str, tuple[str, ...]] | None = None,
    **options: Any,
) -> dict[str, dict]:
    """Run one catalog review; with gap recording, stale labels are reported, kept."""
    return package_review_stage_gaps.run_stage(
        lambda current: apply(root, current, files, **options),
        rows,
        name=name,
        record_gaps=record_review_gaps,
        report=review_gaps,
        reviewed=reviewed,
    )


def _require_reviewed_answers_survive(
    object_id: str,
    prior: dict[str, Any],
    current: dict[str, Any],
    *,
    record: bool,
    gaps: list[dict[str, Any]] | None,
) -> None:
    """Refuse to lose a reviewed answer, or with ``record`` report the lost obligations.

    A dropped classification question is structural and always refuses.  A dropped
    obligation that carried an authored reason or declaration means the ownership
    catalog no longer asks that question.  The maintainer path refuses so the
    developer decides; the polish path must still produce a receipt, so it reports
    the obligations and continues.  The authored text stays in the stored document's
    history, and the gap tells the developer exactly which answers no longer apply.
    """
    if not set(prior["classification"]) <= set(current["classification"]):
        raise ValueError(
            "PACKAGE_MIGRATION_REVIEWED_CLASSIFICATION_DROPPED:" + object_id
        )
    answered = {
        obligation_id
        for obligation_id, binding in prior["obligations"].items()
        if binding.get("reason", "").strip()
        or any(
            value.strip()
            for value in binding.get("declaration", {}).values()
            if isinstance(value, str)
        )
    }
    dropped = sorted(answered - set(current["obligations"]))
    if not dropped:
        return
    if not record:
        raise ValueError("PACKAGE_MIGRATION_REVIEWED_OBLIGATION_DROPPED:" + object_id)
    if gaps is not None:
        gaps.append(
            {
                "stage": "review_refresh",
                "object_id": object_id,
                "gap": "REVIEWED_OBLIGATIONS_DROPPED",
                "obligations": dropped,
            }
        )


def _consequence_retention_reason(object_id: str, kind: str) -> str:
    return namespace_consequences.compiled_role_reason(object_id, kind)


def _row_demands_kind_without_compiler_retention(
    row: dict[str, Any],
    kind: str,
    registry: dict[str, namespace_contracts.KindContract],
    surfaces: dict[str, dict[str, Any]],
) -> bool:
    """Recognize a current local declaration that independently demands ``kind``."""

    labels = {row["kind"], *row.get("specializations", ())}
    labels.update(
        source_kind
        for surface_id in row.get("surfaces", ())
        for source_kind in surfaces.get(surface_id, {}).get("source_kinds", ())
    )
    labels.update(
        label
        for label, decision in row.get("classification", {}).items()
        if type(decision) is dict and decision.get("status") == "APPLIES"
    )
    return any(
        label in registry
        and kind in namespace_contracts.ancestors(registry, label)
        for label in labels
    )


def _current_owned_refutation(
    row: dict[str, Any],
    kind: str,
    files: dict[str, str],
    surface_paths: dict[str, str],
) -> bool:
    """Admit only a fresh, source-owned independent non-applicability review."""

    decision = row.get("classification", {}).get(kind)
    if type(decision) is not dict or decision.get("status") != "DOES_NOT_APPLY":
        return False
    from verifier.runtime.namespace_classification import binding_status

    owned_paths = {
        surface_paths[surface_id]
        for surface_id in row.get("surfaces", ())
        if surface_id in surface_paths
    }
    status, _ = binding_status(decision, files, owned_paths)
    return status == "PASS"


def _retire_compiled_consequence_kind(
    row: dict[str, Any],
    kind: str,
    registry: dict[str, namespace_contracts.KindContract],
) -> None:
    """Remove only artifacts created by the retired compiler-owned role."""

    row["specializations"] = [
        label for label in row["specializations"] if label != kind
    ]
    for obligation in namespace_contracts.requirements_for(registry, (kind,)):
        if obligation["kind"] == kind:
            row["obligations"].pop(obligation["id"], None)


def _apply_required_consequence_kinds(
    rows: dict[str, dict[str, Any]],
    previous: dict[str, dict[str, Any]],
    observed: dict[str, Any],
    registry: dict[str, namespace_contracts.KindContract],
    required_kinds: dict[str, list[str]],
    *,
    reviewed_classifications: dict | None = None,
    reopened_obligations: dict[str, set[str]] | None = None,
) -> None:
    """Compile graph-required additive roles without claiming their obligations pass.

    Local source reviews answer what one owned surface establishes in isolation.
    The selected consequence graph answers the stronger whole-graph question, so
    its additive role must supersede a local denial.  A role compiled by this
    stage is retained on later refreshes even after it enters the demanded set.
    The narrow exception is a current, source-owned independent refutation after
    the graph no longer requires the role; retaining the compiler marker there
    would make its own prior output override the new review forever.

    Newly required and source-reopened obligations get blank bindings. Prior
    bindings are retained only when their exact obligation was not reopened;
    concrete declarations and fulfillment remain separate review questions.
    """

    selected = {
        object_id: set(kinds)
        for object_id, kinds in required_kinds.items()
    }
    surface_rows = {
        surface["surface_id"]: surface
        for surface in observed.get("surfaces", ())
        if type(surface) is dict
        and type(surface.get("surface_id")) is str
        and type(surface.get("path")) is str
    }
    surfaces = {
        surface_id: surface["path"]
        for surface_id, surface in surface_rows.items()
    }
    files = {
        file_row["path"]: file_row["sha256"]
        for file_row in observed.get("census", {}).get("files", ())
        if type(file_row) is dict
        and type(file_row.get("path")) is str
        and type(file_row.get("sha256")) is str
    }
    for object_id, prior in previous.items():
        classifications = prior.get("classification", {})
        if type(classifications) is not dict:
            continue
        for kind, decision in classifications.items():
            if (
                type(decision) is dict
                and decision.get("status") == "APPLIES"
                and decision.get("reason")
                == _consequence_retention_reason(object_id, kind)
            ):
                row = rows.get(object_id)
                if (
                    row is not None
                    and kind not in selected.get(object_id, set())
                    and _current_owned_refutation(row, kind, files, surfaces)
                    and not _row_demands_kind_without_compiler_retention(
                        row, kind, registry, surface_rows
                    )
                ):
                    _retire_compiled_consequence_kind(row, kind, registry)
                    continue
                selected.setdefault(object_id, set()).add(kind)

    if not selected:
        return

    for object_id in sorted(selected):
        row = rows.get(object_id)
        if row is None:
            raise ValueError(
                "PACKAGE_MIGRATION_CONSEQUENCE_OBJECT_MISSING:" + object_id
            )
        owned_paths = sorted(
            {
                surfaces[surface_id]
                for surface_id in row.get("surfaces", ())
                if surface_id in surfaces and surfaces[surface_id] in files
            }
        )
        if not owned_paths:
            raise ValueError(
                "PACKAGE_MIGRATION_CONSEQUENCE_EVIDENCE_MISSING:" + object_id
            )
        evidence = [
            {"path": path, "sha256": files[path]}
            for path in owned_paths
        ]

        for kind in sorted(selected[object_id]):
            contract = registry.get(kind)
            if contract is None:
                raise ValueError(
                    "PACKAGE_MIGRATION_CONSEQUENCE_KIND_UNREGISTERED:"
                    + object_id
                    + ":"
                    + kind
                )
            if kind != row["kind"]:
                if contract.extends is None or not namespace_contracts.compatible_specialization(
                    registry, row["kind"], kind
                ):
                    raise ValueError(
                        "PACKAGE_MIGRATION_CONSEQUENCE_KIND_NOT_SPECIALIZATION:"
                        + object_id
                        + ":"
                        + kind
                    )
                if kind not in row["specializations"]:
                    row["specializations"].append(kind)

            existing_decision = row["classification"].get(kind)
            if not (
                type(existing_decision) is dict
                and existing_decision.get("status") == "APPLIES"
                and existing_decision.get("reason")
                != _consequence_retention_reason(object_id, kind)
            ):
                row["classification"][kind] = {
                    "status": "APPLIES",
                    "reason": _consequence_retention_reason(object_id, kind),
                    "evidence": deepcopy(evidence),
                }
                _remember_reviewed_classification(
                    reviewed_classifications, object_id, kind, row["classification"][kind], "consequence compiler",
                )
            for obligation in namespace_contracts.requirements_for(
                registry, (kind,)
            ):
                if obligation["kind"] != kind:
                    continue
                fields = tuple(obligation["declaration_fields"])
                existing = row["obligations"].get(obligation["id"])
                if existing is None:
                    prior_binding = previous.get(object_id, {}).get(
                        "obligations", {}
                    ).get(obligation["id"])
                    if prior_binding is not None and obligation["id"] not in (
                        (reopened_obligations or {}).get(object_id, set())
                    ):
                        if (
                            type(prior_binding) is not dict
                            or set(prior_binding.get("declaration", {}))
                            != set(fields)
                        ):
                            raise ValueError(
                                "PACKAGE_MIGRATION_CONSEQUENCE_OBLIGATION_CONFLICT:"
                                + object_id
                                + ":"
                                + obligation["id"]
                            )
                        row["obligations"][obligation["id"]] = deepcopy(
                            prior_binding
                        )
                    else:
                        row["obligations"][obligation["id"]] = {
                            "reason": "",
                            "evidence": [],
                            "declaration": {field: "" for field in fields},
                        }
                    continue
                if (
                    type(existing) is not dict
                    or set(existing.get("declaration", {})) != set(fields)
                ):
                    raise ValueError(
                        "PACKAGE_MIGRATION_CONSEQUENCE_OBLIGATION_CONFLICT:"
                        + object_id
                        + ":"
                        + obligation["id"]
                    )


_CORE_GRAPH_REVIEW_KINDS = (
    "ASSET", "EVENT", "HARDWARE", "HARNESS", "HUMAN", "IDENTITY", "MEASUREMENT", "MODEL",
    "OWNER", "POLICY", "RECEIPT", "SENSOR", "SIM", "SPACE", "TRAIN", "VERIFIER",
)
_CORE_GRAPH_PATH = "src/verifier/runtime/package_verifier_graph.py"
# Reviewed retained-core source successors replayed together with the graph worker.
# integration.py only raises the root reasons ledger byte cap from 32 MiB to 64 MiB,
# which reopens the native FINBOT, LEDGER, MARKET, and ROBOT reviews it supports.
_CORE_REVIEWED_SOURCE_SUCCESSORS = {
    "src/verifier/runtime/tier_zero_reasoning/integration.py": (
        "sha256:ac3af73b6d14d49cc045cf8a28635d0a934c232c1483c55d12db376d62abc1c2",
        "sha256:aa4cb34cd7d6aa4f56d239c70e506620d7f182390f63ad3d0d78be6a8c62e691",
        "sha256:a54200ffe0c5a78c98da71a3854d99081a095f96c884a2a7a0d35e0bd9be98e4",
    ),
}
_CORE_SUCCESSOR_REVIEW_KINDS = ("FINBOT", "LEDGER", "MARKET", "ROBOT")


def _core_graph_source_answers(root, rows, previous, files):
    """Replay the retained-core reviews after enrollment of the coordinator graph worker."""
    from verifier.runtime.package_original_kind_catalog_retained import RETAINED_PARTIAL_PROFILE
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = package_semantic_review_core.CORE_OBJECT_ID
    row, prior = rows.get(owner), previous.get(owner)
    if not row or not prior:
        return {}, {}
    old = {kind: prior["classification"].get(kind) for kind in _CORE_GRAPH_REVIEW_KINDS}
    reviewed_transitions = {
        ("sha256:2973e46267daced7ee052646449c43f9186f4e816352c6234708bba1794d0a9b",
         "sha256:9865075587c1f56ef4c481e0a4dc8b9a10015a06e87526240ab6caaf3c796829"),
        ("sha256:5c713b082e0cd9fdc0ee8a9f3804fefc39bc4accf6dbdec21947824288160843",
         "sha256:dbfc13f803e933a78734ba9a10ab3bf333e7281778897479a579e76acc00e8f7"),
        ("sha256:bd3f1f92a7a3117b4b655bbb4c0212881012e563cb681228860f8d973463c3b5",
         "sha256:da83715a4c5337465d9005de5c1cbd1950f7147a85e205d85986c42069abeed1"),
        ("sha256:d28ef64715e846417f95ee085bbf835d78ab392c525f7ac56e16faa05e015132",
         "sha256:5e5cf5c39f67033a01f6e940f4e88282387a57bbf14f35e083066c42ef921f56"),
        # The graph compiler admits requested tier 4 (CLOSURE); no other line changed.
        ("sha256:b7f9394e1433eb0f6eb86473e3e95f14e544bf9633ee2baef62a901d10fb7694",
         "sha256:b253fd5a3fe5800fe32525fcd17f8915f6d9c308949151c2455edd5b4eb74170"),
    }
    if (value_digest(old), files.get(_CORE_GRAPH_PATH)) not in reviewed_transitions:
        return {}, {}
    successors = {path: pins for path, pins in _CORE_REVIEWED_SOURCE_SUCCESSORS.items()
                  if files.get(path) == pins[1]}
    rebound = {_CORE_GRAPH_PATH: None, **{path: pins[0] for path, pins in successors.items()}}
    kinds = _CORE_GRAPH_REVIEW_KINDS + (_CORE_SUCCESSOR_REVIEW_KINDS if successors else ())
    owned = set(package_semantic_review_core.CORE_PATHS)
    if (any(record.get("object_id") != owner or record.get("kind") != "VERIFIER"
            or {s[5:] for s in record["surfaces"] if s.startswith("file:")} != owned
            for record in (row, prior))
            or any(s[5:] in owned for other, record in rows.items() if other != owner
                   for s in record["surfaces"] if s.startswith("file:"))):
        return {}, {}
    specimen = {owner: {**row, "classification": {}, "obligations": {}}}
    native = package_semantic_review_core.apply_package_semantic_review_core(root, specimen, files)[owner]
    retained = apply_original_kind_profile(root, specimen, files, RETAINED_PARTIAL_PROFILE,
                                           selected_object_ids=(owner,))[owner]
    decisions = {}
    for kind in kinds:
        source = native if kind in package_semantic_review_core.REVIEW_KINDS else retained
        decisions[kind] = source["classification"][kind]
    bindings = {key: value for key, value in native["obligations"].items()
                if key.split("-", 1)[0] in kinds}
    for before, after in [(prior["classification"].get(k), v) for k, v in decisions.items()] + [
        (prior["obligations"].get(k), v) for k, v in bindings.items()
    ]:
        if not before or before != {**after, "evidence": before["evidence"]}:
            return {}, {}
        if any(ref["path"] in successors and ref["sha256"] != rebound[ref["path"]]
               for ref in before["evidence"]):
            return {}, {}
        expected = [{**ref, "sha256": files[ref["path"]]} if ref["path"] in rebound else ref
                    for ref in before["evidence"]]
        if after["evidence"] != expected:
            return {}, {}
    return decisions, bindings


def _readopt_core_graph_source(root, rows, previous, files, gaps, reviewed):
    owner = package_semantic_review_core.CORE_OBJECT_ID
    paths = (_CORE_GRAPH_PATH, *_CORE_REVIEWED_SOURCE_SUCCESSORS)
    selected = {path: [g for g in gaps if (g["object_id"], g["path"], g["stage"], g["gap"]) ==
                       (owner, path, "source_semantics", "SOURCE_SEMANTICS_CHANGED")] for path in paths}
    if len(selected[_CORE_GRAPH_PATH]) != 1 or any(len(found) > 1 for found in selected.values()):
        return
    selected = {path: found[0] for path, found in selected.items() if found}
    decisions, bindings = _core_graph_source_answers(root, rows, previous, files)
    if set(selected) - {_CORE_GRAPH_PATH} - {path for path in _CORE_REVIEWED_SOURCE_SUCCESSORS
                                            if files.get(path) == _CORE_REVIEWED_SOURCE_SUCCESSORS[path][1]}:
        return
    row = rows[owner]
    markers = [{"status": "UNRESOLVED", "evidence": [], "reason": "Reopened: the semantics of "
                + path + " changed after this answer was reviewed, so it is not inherited and must be reviewed again."}
               for path in selected]
    for kind, decision in decisions.items():
        holders = [gap for gap in selected.values() if kind in gap["classifications"]]
        if holders and row["classification"].get(kind) in markers:
            row["classification"][kind] = decision
            _remember_reviewed_classification(reviewed, owner, kind, decision, "core graph source review")
            for gap in holders:
                gap["classifications"].remove(kind)
                gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})
    for key, binding in bindings.items():
        empty = {"reason": "", "evidence": [], "declaration": dict.fromkeys(binding["declaration"], "")}
        holders = [gap for gap in selected.values() if key in gap["obligations"]]
        if holders and row["obligations"].get(key) == empty:
            row["obligations"][key] = binding
            for gap in holders:
                gap["obligations"].remove(key)
                gap["readopted_obligations"] = sorted({*gap.get("readopted_obligations", ()), key})


# Agent-rechecked source successors of the retained core (Claude, 2026-12-25), not yet
# read by Tyler.  Each pair is (reviewed bytes, current bytes) of one owned file whose
# change adds only a run-scoped memo.  Readoption replays the same native and retained
# reviews on the current bytes, and keeps the reopened answers only when every one of
# them equals its reviewed answer in everything but that file's evidence digest.
_CORE_AGENT_RECHECKED_SUCCESSORS = {
    # Agent update (Claude, 2026-12-27), not yet read by Tyler: the memo now keeps the
    # parse as JSON text and also keeps the last parse outside a scope (speed only).
    "src/verifier/runtime/tier_zero_reasoning/reasons_dsl.py": (
        "sha256:455fd0a650b3f75c5b2ce57ad3e1b759322e2d826644dc141f03e4574b0b2b4b",
        "sha256:556354b3135d22af35f8bff7c4b39757889a9b3f11284d23167f49a503971a76",
    ),
}


_CORE_AGENT_RECHECK_PRODUCER = "agent-rechecked core source successor"


def _core_agent_successor_answers(root, rows, previous, files, kinds, keys):
    """Replay the retained-core reviews on agent-rechecked successor bytes.

    Returns the answers for ``kinds`` and bindings for ``keys`` only when every one
    equals its reviewed answer in ``previous`` in everything but the successor files'
    evidence digests; otherwise returns two empty mappings.
    """
    from verifier.runtime.package_original_kind_catalog_retained import RETAINED_PARTIAL_PROFILE
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = package_semantic_review_core.CORE_OBJECT_ID
    row, prior = rows.get(owner), previous.get(owner)
    paths = {path for path, (_, new) in _CORE_AGENT_RECHECKED_SUCCESSORS.items() if files.get(path) == new}
    owned = set(package_semantic_review_core.CORE_PATHS)
    if (not row or not prior or not paths or not kinds or not paths <= owned
            or any(record.get("object_id") != owner or record.get("kind") != "VERIFIER"
                   or {s[5:] for s in record["surfaces"] if s.startswith("file:")} != owned
                   for record in (row, prior))
            or any(s[5:] in owned for other, record in rows.items() if other != owner
                   for s in record["surfaces"] if s.startswith("file:"))):
        return {}, {}
    specimen = {owner: {**row, "classification": {}, "obligations": {}}}
    native = package_semantic_review_core.apply_package_semantic_review_core(root, specimen, files)[owner]
    retained = apply_original_kind_profile(root, specimen, files, RETAINED_PARTIAL_PROFILE,
                                           selected_object_ids=(owner,))[owner]

    def rebound(before, after):
        if type(before) is not dict or type(after) is not dict or before != {**after, "evidence": before["evidence"]}:
            return False
        if not any(ref["path"] in paths for ref in before["evidence"]) or any(
                ref["path"] in paths and ref["sha256"] != _CORE_AGENT_RECHECKED_SUCCESSORS[ref["path"]][0]
                for ref in before["evidence"]):
            return False
        return after["evidence"] == [
            {**ref, "sha256": files[ref["path"]]} if ref["path"] in paths else ref
            for ref in before["evidence"]]

    decisions, bindings = {}, {}
    for kind in sorted(kinds):
        source = native if kind in package_semantic_review_core.REVIEW_KINDS else retained
        after = source["classification"].get(kind)
        if not rebound(prior["classification"].get(kind), after):
            return {}, {}
        decisions[kind] = after
    for key in sorted(keys):
        source = native if key.split("-", 1)[0] in package_semantic_review_core.REVIEW_KINDS else retained
        after = source.get("obligations", {}).get(key)
        if not rebound(prior["obligations"].get(key), after):
            return {}, {}
        bindings[key] = after
    return decisions, bindings


def _readopt_core_agent_rechecked_successor(root, rows, previous, files, gaps, reviewed):
    """Carry the retained-core answers across an agent-rechecked memo-only source successor."""
    owner = package_semantic_review_core.CORE_OBJECT_ID
    row = rows.get(owner)
    selected = [gap for gap in gaps if gap["object_id"] == owner]
    if (not row or not selected or len({gap["path"] for gap in selected}) != len(selected)
            or any((gap["stage"], gap["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
                   or gap["path"] not in _CORE_AGENT_RECHECKED_SUCCESSORS
                   or files.get(gap["path"]) != _CORE_AGENT_RECHECKED_SUCCESSORS[gap["path"]][1]
                   for gap in selected)):
        return
    markers = [{"status": "UNRESOLVED", "evidence": [], "reason": "Reopened: the semantics of "
                + gap["path"] + " changed after this answer was reviewed, so it is not inherited and must be reviewed again."}
               for gap in selected]
    kinds = {kind for gap in selected for kind in gap["classifications"]}
    keys = {key for gap in selected for key in gap["obligations"]}
    if any(row["classification"].get(kind) not in markers for kind in kinds):
        return
    decisions, bindings = _core_agent_successor_answers(root, rows, previous, files, kinds, keys)
    if set(decisions) != kinds or set(bindings) != keys:
        return
    if any(row["obligations"].get(key) != {"reason": "", "evidence": [],
                                           "declaration": dict.fromkeys(binding.get("declaration", {}), "")}
           for key, binding in bindings.items()):
        return
    for kind, decision in decisions.items():
        row["classification"][kind] = decision
        _remember_reviewed_classification(reviewed, owner, kind, decision, _CORE_AGENT_RECHECK_PRODUCER)
    for key, binding in bindings.items():
        row["obligations"][key] = binding
    for gap in selected:
        gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()),
                                                   *(set(gap["classifications"]) & kinds)})
        gap["classifications"] = sorted(set(gap["classifications"]) - kinds)
        gap["readopted_obligations"] = sorted({*gap.get("readopted_obligations", ()),
                                               *(set(gap["obligations"]) & keys)})
        gap["obligations"] = sorted(set(gap["obligations"]) - keys)


def _simulation_meter_evidence_transition(before, after):
    """Bind the reviewed 18-source simulation preimage to the measured-resource revision."""
    return (value_digest(before), value_digest(after)) == (
        "sha256:95d0716c2570ad0f5121a0960264255ecc3f712992558ad37ad7a1e58ca7e8d1",
        "sha256:af46225e28ed9d5e0a53aea6c3d5106eab1e28498cdee2de5a1f2477b89bdef3",
    )


_MANIFEST_WRITE_REVIEW_OWNER = "vstd-manifest-write"
_MANIFEST_WRITE_REVIEW_PREIMAGE = "sha256:b94819dc5233976f48439121c2642694e54d2ab07e949afc39c3199c41816cba"
_MANIFEST_WRITE_REVIEW_SOURCES = {
    "src/verifier/runtime/manifest_write_execution.py": "sha256:7de8f0d0eadb1a505bd1229ee71e9a0ab9cecafb089db49e6812b55074eb66c7",
    "src/verifier/runtime/manifest_write_worker.py": "sha256:21dad3d7b40c9dc8e976e63aa502652224fd8125666f5d13d5ce4d1d3da11b61",
    "src/verifier/runtime/namespace_cli.py": "sha256:70319f32d64fbe25a2a0d49bb46a285d476cd339af632394d2e35325fe0cb7db",
}


def _reviewed_manifest_write_cells(root, previous, rows, files):
    """Independently recompile one exact manifest-write source successor."""
    from verifier.runtime.package_original_kind_catalog_retained import RETAINED_PARTIAL_PROFILE
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = _MANIFEST_WRITE_REVIEW_OWNER
    pins = _MANIFEST_WRITE_REVIEW_SOURCES
    prior, current = previous.get(owner), rows.get(owner)
    if (prior is None or current is None or value_digest(prior) != _MANIFEST_WRITE_REVIEW_PREIMAGE
            or current["kind"] != prior["kind"]
            or package_namespace_review._owned_file_paths(current) != set(pins)
            or any(files.get(path) != expected for path, expected in pins.items())
            or any("file:" + path in other["surfaces"]
                   for other_id, other in rows.items() if other_id != owner for path in pins)):
        return {}, {}
    package_namespace_review._current_evidence(root, tuple(pins), files, object_id=owner)
    roles = ("TRANSACTION", "PROTOCOL")
    # FINBOT remains a graph compilation result.
    old_classes = {
        kind: value for kind, value in prior["classification"].items() if kind != "FINBOT"
        and any(ref["path"] in pins for ref in value["evidence"])
    }
    old_bindings = {
        name: value for name, value in prior["obligations"].items()
        if name.split("-", 1)[0] in roles
    }
    seed = deepcopy(prior)
    for kind in old_classes:
        seed["classification"][kind] = {"status": "UNRESOLVED", "reason": "", "evidence": []}
    for name in old_bindings:
        del seed["obligations"][name]
    reproduced = apply_original_kind_profile(
        root, {owner: seed}, files, RETAINED_PARTIAL_PROFILE, selected_object_ids=(owner,),
        unestablished_primary="record", unreviewed_paths="record", superseded_refutations="record",
    )[owner]
    classes = {kind: reproduced["classification"][kind] for kind in old_classes}
    bindings = {}
    for role in roles:
        review = _canonical_review_selection(
            root, {**current, "classification": {}, "obligations": {}}, files,
            package_namespace_review, role, "MANIFEST_WRITE", refresh_reviewed=True,
        )
        classes[role] = review["decision"]
        bindings.update(review["bindings"])
    for kind, answer in classes.items():
        classes[kind] = {**answer, "reason": _compiled_classification_reason(answer["status"], answer["reason"])}

    def rebound(cell):
        return {**cell, "evidence": [{**ref, "sha256": files[ref["path"]]} for ref in cell["evidence"]]}

    if (len(classes) != 27 or len(bindings) != 6
            or sum(len(value["declaration"]) for value in bindings.values()) != 24
            or classes != {kind: rebound(value) for kind, value in old_classes.items()}
            or bindings != {name: rebound(value) for name, value in old_bindings.items()}):
        raise ValueError("MANIFEST_WRITE_REVIEW_MEANING_DIFFERS")
    return classes, bindings


def _readopt_manifest_write_source(root, previous, rows, files, gaps, reviewed):
    owner = _MANIFEST_WRITE_REVIEW_OWNER
    selected = [gap for gap in gaps if gap["object_id"] == owner]
    if not selected:
        return
    classes, bindings = _reviewed_manifest_write_cells(root, previous, rows, files)
    if not classes:
        return
    prior = previous[owner]
    row = rows[owner]
    changed_paths = {
        ref["path"] for cell in prior["classification"].values() for ref in cell["evidence"]
        if ref["path"] in _MANIFEST_WRITE_REVIEW_SOURCES and files.get(ref["path"]) != ref["sha256"]
    }
    if ({gap["path"] for gap in selected} != changed_paths or len(selected) != len(changed_paths)
            or any((gap["stage"], gap["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
                   for gap in selected)):
        return
    for cells, section, gap_key in (
        (classes, "classification", "classifications"), (bindings, "obligations", "obligations"),
    ):
        for name, expected in cells.items():
            witnessed = [gap for gap in selected if any(
                ref["path"] == gap["path"] for ref in prior[section][name]["evidence"]
            )]
            already_key = "readopted_" + gap_key
            if not witnessed or any(
                name not in gap[gap_key] and name not in gap.get(already_key, ()) for gap in witnessed
            ):
                raise ValueError("MANIFEST_WRITE_REVIEW_REOPENING_DIFFERS:" + name)
            if section == "classification":
                eligible = [{"status": "UNRESOLVED", "evidence": [], "reason":
                             f"Reopened: the semantics of {gap['path']} changed after this answer was reviewed, "
                             "so it is not inherited and must be reviewed again."} for gap in witnessed]
            else:
                eligible = [{"reason": "", "evidence": [], "declaration": dict.fromkeys(expected["declaration"], "")}]
            actual = row[section].get(name)
            if actual != expected and actual not in eligible:
                raise ValueError("MANIFEST_WRITE_REVIEW_REOPENING_DIFFERS:" + name)
    for cells, section, gap_key in (
        (classes, "classification", "classifications"), (bindings, "obligations", "obligations"),
    ):
        row[section].update(deepcopy(cells))
        for gap in selected:
            affected = set(gap[gap_key]).intersection(cells)
            already_key = "readopted_" + gap_key
            gap[gap_key] = sorted(set(gap[gap_key]) - affected)
            gap[already_key] = sorted(set(gap.get(already_key, ())) | affected)
    for kind, answer in classes.items():
        _remember_reviewed_classification(reviewed, owner, kind, answer, "manifest-write source review")


def _readopt_package_object_retention(root, rows, previous, files, gaps, reviewed, *, owner="vstd-package-object"):
    """Recompile retained roles after an enrolled source or reasons-ledger change."""
    from verifier.runtime.package_original_kind_catalog_retained import RETAINED_PARTIAL_PROFILE
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    if owner not in ("vstd-package-object", "vstd-simulation", _MODEL_HARDWARE_BACKEND_OWNER):
        return
    row, prior = rows.get(owner), previous.get(owner)
    if row is None or prior is None:
        return
    pending = {kind: [gap for gap in gaps if gap["object_id"] == owner and kind in gap["classifications"]]
               for kind, cell in prior["classification"].items()
               if cell["status"] == "APPLIES" and row["classification"].get(kind, {}).get("status") == "UNRESOLVED"}
    pending = {kind: selected for kind, selected in pending.items() if selected}
    if not pending:
        return
    assignment = next(a for a in RETAINED_PARTIAL_PROFILE.assignments if a.object_id == owner)
    owned = tuple(assignment.expected_owned_paths)
    if (any(r["object_id"] != owner or r["kind"] != assignment.expected_primary or
            {s[5:] for s in r["surfaces"] if s.startswith("file:")} != set(owned) for r in (row, prior))
            or any("file:" + path in candidate["surfaces"] for key, candidate in rows.items()
                   if key != owner for path in owned)):
        raise ValueError("PACKAGE_OBJECT_RETENTION_SOURCE_OWNERSHIP_DIFFERS")

    demand = _documented_applies_keys(root) if owner == "vstd-package-object" else frozenset()
    specimen = {**row, "classification": {}, "obligations": {}}
    answers = apply_original_kind_profile(root, {owner: specimen}, files, RETAINED_PARTIAL_PROFILE,
                                          selected_object_ids=(owner,))[owner]["classification"]
    for kind, selected in pending.items():
        if kind not in answers or (owner == "vstd-package-object" and (owner, kind) not in demand):
            continue
        before, answer = prior["classification"][kind], answers[kind]
        changed = {item["path"] for item in before["evidence"] if files.get(item["path"]) != item["sha256"]}
        gap_paths = {g["path"] for g in selected}
        allowed_paths = {"reasons.vstd", "tests/test_package_api_surface_admission.py"}
        review_path = "tests/test_package_manifest_refresh_review_policy.py"
        reviewed_test_revisions = {
            ("sha256:0f12e4a9b76e9d2a4199da1a3a3e24c32614a08ae274057975b9bb5a217b16cc",
             "sha256:5cf0a9682cd9d6659036aba12eb05ad584d05c65933ad4d4dd94fd6ee5e7e562"),
            ("sha256:4f676530410de302cab465df1d1314747179b907ebbb718e22083c8dc62d7e3f",
             "sha256:0f12e4a9b76e9d2a4199da1a3a3e24c32614a08ae274057975b9bb5a217b16cc"),
            ("sha256:e48df02bf1bc7a8f57851ba20952dbb65aec74ded1d9239d27ca93d3771345a5",
             "sha256:4f676530410de302cab465df1d1314747179b907ebbb718e22083c8dc62d7e3f"),
            ("sha256:9f64d44df4510183721c7e8dead6e247901a0701d327c9dbf2e6e1990da1ad5e",
             "sha256:e48df02bf1bc7a8f57851ba20952dbb65aec74ded1d9239d27ca93d3771345a5"),
            ("sha256:9f64d44df4510183721c7e8dead6e247901a0701d327c9dbf2e6e1990da1ad5e",
             "sha256:895664c8d8da9dfe38b574c6f44abc61195c1a747830713a414d0ff2fd27cedc"),
            ("sha256:e1d1cc0eef26e3499f381a410236d1777e26b46cf75ed6a89dcae5d145e50dda",
             "sha256:9f64d44df4510183721c7e8dead6e247901a0701d327c9dbf2e6e1990da1ad5e"),
            ("sha256:f12ea7852be6553f6df97c9cd3daff2c2a2ec25df9ee981dffb928ea29051597",
             "sha256:62c739af10613e5cfa8fc0242f18850d7982e41b12b7b6b4e818e4d77819a226"),
            ("sha256:62c739af10613e5cfa8fc0242f18850d7982e41b12b7b6b4e818e4d77819a226",
             "sha256:af9663ebe57a9ec2b250ca71dd8d82d319afa4a73f311e022125cb0a466519a8"),
            ("sha256:af9663ebe57a9ec2b250ca71dd8d82d319afa4a73f311e022125cb0a466519a8",
             "sha256:fe7817c9c446da9f502cdc8f9f167c409776fe5953258bd36478bfad34d35792"),
            ("sha256:fe7817c9c446da9f502cdc8f9f167c409776fe5953258bd36478bfad34d35792",
             "sha256:e1d1cc0eef26e3499f381a410236d1777e26b46cf75ed6a89dcae5d145e50dda"),
            ("sha256:5cf0a9682cd9d6659036aba12eb05ad584d05c65933ad4d4dd94fd6ee5e7e562",
             "sha256:292dc363b86fa4c8eb2b4609135eca2d559fca884f0023f124e198698b64cd00"),
        }
        if any(ref["path"] == review_path and
               (ref["sha256"], files.get(review_path)) in reviewed_test_revisions
               for ref in before["evidence"]):
            allowed_paths.add(review_path)
        blocked_test = "tests/test_self_polish_blocked_human_diagnostics.py"
        if owner == "vstd-package-object" and any(
                ref["path"] == blocked_test and (ref["sha256"], files.get(blocked_test)) == (
                    "sha256:193423ac7d6fe1a148fb5112dd4d35dae1f7ef8882cbdf117443457ba8cdbb85",
                    "sha256:2e19a88111425fad66962c730f22e073015ffc6b77cc107ea32b14dbd0a8fcb4",
                ) for ref in before["evidence"]):
            allowed_paths.add(blocked_test)
        integrity_path = "tests/test_package_execution_source_integrity.py"
        if any(ref["path"] == integrity_path and
               (ref["sha256"], files.get(integrity_path)) == (
                   "sha256:ccefa7919f776bb2723e705522add64cdef0da80ae99b40b39140596d0a6201d",
                   "sha256:f1eb7f1231b187971c7d2771e30c9bb354e63392055a3bcbca7ee02147678384",
               )
               for ref in before["evidence"]):
            allowed_paths.add(integrity_path)
        census_test = "tests/test_package_semantic_ownership_current_untracked.py"
        if owner == "vstd-package-object" and any(
                ref["path"] == census_test and (ref["sha256"], files.get(census_test)) == (
                    "sha256:cb63ac4f0942318f5cfb3276d97843cb8549982ec93b7327d5bbae4700fa83c5",
                    "sha256:666643d7b383d459d6865ba760e7336bbbe96ad61189b55095e6ae7540e123f2",
                ) for ref in before["evidence"]):
            allowed_paths.add(census_test)
        # The sim/model ownership census test re-pins only the model hardware
        # contract digest and its census aggregate for the Linux backend.
        sim_model_census_test = "tests/test_package_semantic_ownership_domains_sim_model.py"
        if owner == "vstd-package-object" and any(
                ref["path"] == sim_model_census_test and (ref["sha256"], files.get(sim_model_census_test)) == (
                    "sha256:79706b7c614c1342dd3fc024b2c437e95b6dbc90b42f9e2562cec3493eb25934",  # predecessor pin
                    "sha256:c4de2816d935fdda392ad972a19413641450725e96ec89c9c597dcb62836491e",
                ) for ref in before["evidence"]):
            allowed_paths.add(sim_model_census_test)
        ordering_test = "tests/test_package_source_answer_reopening.py"
        if owner == "vstd-package-object" and any(
                ref["path"] == ordering_test and (ref["sha256"], files.get(ordering_test)) == (
                    "sha256:184d3d858c11c2b52f81ee04f77b181340593c117540bec79b54226618df1801",
                    "sha256:0a018cd8ef8f8b613fc8ffe4b04a1c9cede14ca9b63945fd2904e134a92c84b4",
                ) for ref in before["evidence"]):
            allowed_paths.add(ordering_test)
        graph_test = "tests/test_package_graph_composition_verdicts.py"
        if any(ref["path"] == graph_test and (ref["sha256"], files.get(graph_test)) == (
                "sha256:db27456c17a73cf0ebab4b5934873772df49cc191a938462f001ff2e8ea168e8",
                "sha256:bd40678feceab343178419227f2cd30484529b518c43aa25b6dc852031b78d40",
        ) for ref in before["evidence"]):
            allowed_paths.add(graph_test)
        reference_path = "docs/reference.html"
        if any(ref["path"] == reference_path and
               (ref["sha256"], files.get(reference_path)) == (
                   "sha256:477af417f3408065fd0c845d8fa7417e9a3396d08d7540651786b5f17dfe9d09",
                   "sha256:4ecbb30ab26e84786be6e694fe40fdfad7f480fcdba7223f4ca0b29cad71cb01",
               )
               for ref in before["evidence"]):
            allowed_paths.add(reference_path)
        if owner == "vstd-simulation":
            if not _simulation_meter_evidence_transition(before["evidence"], answer["evidence"]):
                continue
            allowed_paths = {"src/verifier/domains/contracts/sim_resource_fresh.py"}
        if owner == _MODEL_HARDWARE_BACKEND_OWNER:
            # The retained MODEL answers are reproduced unchanged by the audited
            # profile over the Linux-backend revision of the hardware contract.
            backend = _MODEL_HARDWARE_BACKEND_PATH
            if not any(ref["path"] == backend
                       and (ref["sha256"], files.get(backend)) == _MODEL_HARDWARE_BACKEND_TRANSITION
                       for ref in before["evidence"]):
                continue
            allowed_paths = {backend}
        if (not changed or not gap_paths <= changed
                or not changed <= allowed_paths
                or any((g["stage"], g["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED") for g in selected)):
            continue
        compact = {**answer, "reason": _compiled_classification_reason(answer["status"], answer["reason"])}
        if (answer["status"] != "APPLIES" or before != {**compact, "evidence": before["evidence"]}
                or [ref["path"] for ref in before["evidence"]] != [ref["path"] for ref in answer["evidence"]]):
            continue
        markers = [{"status": "UNRESOLVED", "reason": f"Reopened: the semantics of {path} changed after "
                    "this answer was reviewed, so it is not inherited and must be reviewed again.", "evidence": []}
                   for path in gap_paths]
        if row["classification"][kind] not in markers:
            continue
        row["classification"][kind] = answer
        _remember_reviewed_classification(reviewed, owner, kind, answer, RETAINED_PARTIAL_PROFILE.profile_id)
        for gap in selected:
            gap["classifications"].remove(kind)
            gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})



# Agent update (Claude, 2026-12-28), not yet read by Tyler. The package origin-rights step
# (licensing package and its tests) adds source files to the package object's compiled
# FINBOT answer. The answer itself is unchanged: APPLIES, compiled role reason, every
# earlier evidence file at its reviewed digest. Only these exact files at these exact
# digests may join its evidence; any other addition, removal or edit is not readopted.
_ORIGIN_STEP_FINBOT_PRIOR_EVIDENCE_SET = "sha256:218e6ce9c1895614b3d3e85d8b00383fca5784311ef3ac619e482a81f35da39f"
_ORIGIN_STEP_FINBOT_ADDED_EVIDENCE = {
    "src/verifier/licensing/__init__.py":
        "sha256:4c56ef1027ad3c71c93dc4c7781cbaf9522d79817af2a7a66c9a57808e9426d6",
    "src/verifier/licensing/fetch.py":
        "sha256:18c483e3467ee9c8a9c8814a37aacb1f541e60603ef976caa5fd9c4b8fc9dde7",
    "src/verifier/licensing/gitindex.py":
        "sha256:b5a07d2f2b6574b2c479596106f539db5b09d45b95f0c7c37c10d408e1676482",
    "src/verifier/licensing/identify.py":
        "sha256:3d916a44a09bdc7513770459af645960c41ab17701cfb5c344a3de12902aa3a9",
    "src/verifier/licensing/numbers.py":
        "sha256:bb6709d4cd0c47ab0051eeeeba656b974d4c336cf85e6565e930906a91147508",
    "src/verifier/licensing/policy.py":
        "sha256:6582727d5f3ea8aed85602b197b0b2d38cfb9fff702f68b1051899d4e9b638bb",
    "src/verifier/licensing/reference_texts.py":
        "sha256:e0356e0a90a4de1d20e61a03740552650715c7084f9156e5f6c6a79f05fc1c0b",
    "src/verifier/licensing/sources.py":
        "sha256:e1bf408ed664c98f62650ceff5584a15af3a42b032826912d8adb13a37f1cfec",
    "src/verifier/licensing/store.py":
        "sha256:f72a9a8151c703e10dafc2025d93d4fe1d2c1c953d95393f2693d0bad6d06a50",
    "tests/test_licensing.py":
        "sha256:4d42f0f5678c9f1b73ac3784586472deeab5742c3674019957e633a7bfcb2550",
    "tests/test_package_origin_rights.py":
        "sha256:1484b62151ef6bc7587cee34954df57fdc9a7e12ccab88d23aad13bcf5f964b4",
}


def _origin_step_package_evidence_holds(before, answer, files) -> bool:
    """Whether the package object's FINBOT answer is unchanged but for the exact added origin-step files.

    Agent update (Claude, 2026-12-28), not yet read by Tyler.  The origin and rights
    step adds nine licensing files and two tests that no other object owns, so they
    join the package object's leftover files and its FINBOT evidence list.  The
    answer itself (APPLIES, compiled role reason, every other field) must be the same,
    every prior evidence file must be at its recorded bytes, the prior evidence set
    must be the reviewed one, and the additions must be exactly these eleven files at
    these exact bytes.  Nothing passes because of this: the money obligations stay
    required; only the evidence list may grow.  The consequence compiler writes the
    answer; the manifest refresh calls this check before it accepts the growth.
    """
    from verifier.runtime import namespace_consequences

    owner, kind = "vstd-package-object", "FINBOT"
    if type(before) is not dict or type(answer) is not dict or files is None:
        return False
    if (before.get("status") != "APPLIES"
            or before.get("reason") != namespace_consequences.compiled_role_reason(owner, kind)
            or {k: v for k, v in before.items() if k != "evidence"}
            != {k: v for k, v in answer.items() if k != "evidence"}
            or type(before.get("evidence")) is not list or type(answer.get("evidence")) is not list):
        return False
    old = sorted(before["evidence"], key=lambda ref: ref["path"])
    if value_digest(old) != _ORIGIN_STEP_FINBOT_PRIOR_EVIDENCE_SET:
        return False
    old_map = {ref["path"]: ref["sha256"] for ref in old}
    new_map = {ref["path"]: ref["sha256"] for ref in answer["evidence"]}
    if len(new_map) != len(answer["evidence"]) or len(old_map) != len(old):
        return False
    added = {path: digest for path, digest in new_map.items() if path not in old_map}
    return not (any(new_map.get(path) != digest or files.get(path) != digest for path, digest in old_map.items())
                or added != _ORIGIN_STEP_FINBOT_ADDED_EVIDENCE
                or any(files.get(path) != digest for path, digest in added.items()))


def _documented_applies_keys(root: Path) -> frozenset[tuple[str, str]]:
    """Return exact checked root-ledger APPLIES coordinates for migration."""

    from verifier.runtime.tier_zero_reasoning import integration as reason_integration

    if not (root / "reasons.vstd").is_file():
        return frozenset()
    selection = reason_integration.select_root_reasons(root)
    return frozenset(
        (decision["object_id"], decision["object_kind"])
        for decision in selection.classification_decisions
        if decision.get("decision") == "APPLIES"
        and decision.get("object_kind")
        in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
    )


def _retain_checked_documentary_required_bindings(
    root, namespace, representation_updates, previous, selection, observed, registry,
):
    """Carry only exact numbered declarations independently accepted by Admission."""
    from verifier.runtime import namespace_admission, namespace_classification

    if selection is None:
        return
    epoch = selection.authority.get("sha256")
    marker_epoch = epoch == namespace_admission._MARKER_REQUIRED_REASON_EPOCH
    if not marker_epoch and epoch != namespace_admission._DOCUMENTARY_REQUIRED_REASON_EPOCH:
        return
    # Refresh may add its selected HARNESS representation, which is outside this cohort.
    represented = frozenset(update["object_id"] for update in representation_updates)
    roles = set(namespace_admission._DOCUMENTARY_REQUIRED_ROLES)
    if marker_epoch:
        roles.update((owner, kind)
                     for owner in namespace_admission._MARKER_REQUIRED_PATHS
                     for kind in namespace_admission._MARKER_REQUIRED_KINDS)
    exact = {
        (row["object_id"], row["coordinate"])
        for row in selection.obligation_decisions
        if row["decision"] == "REQUIRED" and "-0." in row["coordinate"]
        and (row["object_id"], row["coordinate"].split("-", 1)[0]) in roles
    }
    rows = {row["object_id"]: row for row in namespace["objects"]}
    staged = {}
    for owner, coordinate in sorted(exact):
        before = previous.get(owner, {}).get("obligations", {}).get(coordinate)
        current = rows[owner]["obligations"].get(coordinate)
        if before is None or (current is not None and current != before):
            raise ValueError("PACKAGE_MIGRATION_DOCUMENTARY_REQUIRED_BINDING_PREIMAGE_DIFFERS")
        if owner not in staged:
            staged[owner] = dict(rows[owner]["obligations"])
        staged[owner][coordinate] = deepcopy(before)
    proposed = {**namespace, "objects": [
        {**row, "obligations": staged[row["object_id"]]} if row["object_id"] in staged else row
        for row in namespace["objects"]
    ]}
    context = namespace_classification.refutation_context(
        observed, value_digest(namespace_admission.mechanism_binding()), root=root
    )
    consequence = namespace_consequences.assess_consequences(
        proposed["objects"], registry, observed, proposed.get("consequence_graph")
    )
    bindings, _ = namespace_admission._checked_documentary_required_projection(
        proposed, represented, selection, observed, context, consequence
    )
    if {(binding["object_id"], binding["coordinate"]) for binding in bindings} != exact:
        raise ValueError("PACKAGE_MIGRATION_DOCUMENTARY_REQUIRED_BINDING_SCOPE_DIFFERS")
    namespace_classification._exact_required_binding_index(proposed["objects"], registry, bindings)
    for owner, obligations in staged.items():
        rows[owner]["obligations"] = obligations


def _apply_documented_obligation_bindings(
    root: Path,
    rows: dict[str, dict[str, Any]],
    observed: dict[str, Any],
    registry: dict[str, namespace_contracts.KindContract],
) -> Any:
    """Compile checked demand-only reasons into source-bound Tier-0 bindings.

    ``reasons.vstd`` is the sole authored authority for conservative APPLIES
    decisions.  Those decisions retain an obligation without changing the
    compiled source-role cell or adding a specialization label.  The resulting
    declarations deliberately keep the concrete mechanism and semantic
    fulfillment ``NOT_ESTABLISHED``; they establish only that every required
    Tier-0 field has an explicit, current-source-bound repository answer.

    Compiler-selected APPLIES roles can also arrive with the canonical blank
    candidate installed by ``_apply_required_consequence_kinds``.  Fill those
    candidates under the same bounded claim instead of leaving a required row
    structurally unanswered.
    """

    from verifier.runtime.tier_zero_reasoning import integration as reason_integration

    selection = reason_integration.select_root_reasons(root)
    documented = reason_integration.documented_applicability_answers(
        selection, list(rows.values())
    )
    selected: dict[tuple[str, str], dict[str, str]] = {}
    for answer in documented:
        object_id = answer.get("object_id")
        kind = answer.get("object_kind")
        reason_id = answer.get("reason_id")
        if (
            type(object_id) is not str
            or type(kind) is not str
            or type(reason_id) is not str
            or not reason_id
            or answer.get("decision") != "APPLIES"
            or object_id not in rows
            or kind not in registry
        ):
            raise ValueError("PACKAGE_MIGRATION_DOCUMENTED_APPLICABILITY_INVALID")
        selected[object_id, kind] = {"reason_id": reason_id}

    # A graph/compiler-selected APPLIES role is independently necessary even
    # when the sole reason ledger has no open-cell answer for it.  Its blank
    # candidate is therefore materialized from the compiled decision itself.
    for object_id, row in rows.items():
        classifications = row.get("classification", {})
        if type(classifications) is not dict:
            raise ValueError(
                "PACKAGE_MIGRATION_DOCUMENTED_CLASSIFICATION_INVALID:" + object_id
            )
        for kind, decision in classifications.items():
            if (
                kind in registry
                and type(decision) is dict
                and decision.get("status") == "APPLIES"
            ):
                selected.setdefault((object_id, kind), {})

    surface_paths = {
        surface["surface_id"]: surface["path"]
        for surface in observed.get("surfaces", ())
        if type(surface) is dict
        and type(surface.get("surface_id")) is str
        and type(surface.get("path")) is str
    }
    files = {
        item["path"]: item["sha256"]
        for item in observed.get("census", {}).get("files", ())
        if type(item) is dict
        and type(item.get("path")) is str
        and type(item.get("sha256")) is str
    }

    for object_id, kind in sorted(selected):
        row = rows[object_id]
        owned_paths = sorted(
            {
                surface_paths[surface_id]
                for surface_id in row.get("surfaces", ())
                if surface_id in surface_paths and surface_paths[surface_id] in files
            },
            key=lambda path: (len(path.encode("utf-8")), path),
        )
        if not owned_paths:
            raise ValueError(
                "PACKAGE_MIGRATION_DOCUMENTED_OBLIGATION_EVIDENCE_MISSING:"
                + object_id
                + ":"
                + kind
            )
        # This binding declares only that the obligation remains required while
        # fulfillment is NOT_ESTABLISHED.  Admission requires one current file
        # owned by the object for that bounded statement; repeating every owned
        # path in every retained obligation adds no claim and can exhaust the
        # package envelope.  The selected source-semantic profile independently
        # binds the complete reviewed source denominator.
        evidence = [
            {"path": owned_paths[0], "sha256": files[owned_paths[0]]}
        ]
        obligations = row.get("obligations")
        if type(obligations) is not dict:
            raise ValueError(
                "PACKAGE_MIGRATION_DOCUMENTED_OBLIGATIONS_INVALID:" + object_id
            )
        for obligation in namespace_contracts.requirements_for(registry, (kind,)):
            if obligation["kind"] != kind:
                continue
            obligation_id = obligation["id"]
            fields = tuple(obligation["declaration_fields"])
            existing = obligations.get(obligation_id)
            if existing is not None:
                if type(existing) is not dict or set(existing) != {
                    "reason",
                    "evidence",
                    "declaration",
                }:
                    raise ValueError(
                        "PACKAGE_MIGRATION_DOCUMENTED_OBLIGATION_CONFLICT:"
                        + object_id
                        + ":"
                        + obligation_id
                    )
                declaration = existing["declaration"]
                if type(declaration) is not dict or set(declaration) != set(fields):
                    raise ValueError(
                        "PACKAGE_MIGRATION_DOCUMENTED_OBLIGATION_CONFLICT:"
                        + object_id
                        + ":"
                        + obligation_id
                    )
                complete = (
                    type(existing["reason"]) is str
                    and bool(existing["reason"].strip())
                    and type(existing["evidence"]) is list
                    and bool(existing["evidence"])
                    and all(
                        type(value) is str and bool(value.strip())
                        for value in declaration.values()
                    )
                )
                generated_not_established = (
                    all(value == "NOT_ESTABLISHED" for value in declaration.values())
                    and (
                        existing["reason"]
                        == "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."
                        or (
                            existing["reason"].startswith("reasons.vstd:")
                            and existing["reason"].endswith(
                                "; fulfillment NOT_ESTABLISHED."
                            )
                        )
                    )
                )
                blank = (
                    existing["reason"] == ""
                    and existing["evidence"] == []
                    and all(value == "" for value in declaration.values())
                )
                # These bounded NOT_ESTABLISHED rows are compiler output, not
                # independently fulfilled obligation evidence.  Re-materialize
                # them on every refresh so a changed reasons.vstd or owned
                # source byte cannot leave an otherwise complete-looking stale
                # binding behind.  Preserve every independently completed row.
                if complete and not generated_not_established:
                    continue
                if not (blank or generated_not_established):
                    raise ValueError(
                        "PACKAGE_MIGRATION_DOCUMENTED_OBLIGATION_CONFLICT:"
                        + object_id
                        + ":"
                        + obligation_id
                    )
            obligations[obligation_id] = {
                "reason": (
                    (
                        "reasons.vstd:"
                        + selected[object_id, kind]["reason_id"]
                        if "reason_id" in selected[object_id, kind]
                        else "objects.vstd APPLIES"
                    )
                    + "; fulfillment NOT_ESTABLISHED."
                ),
                "evidence": deepcopy(evidence),
                "declaration": {
                    field: "NOT_ESTABLISHED"
                    for field in fields
                },
            }
    return selection


def _compiled_classification_reason(status: str, reason: str) -> str:
    """Compatibility alias for the shared compiled classification projection."""

    return namespace_consequences.compiled_classification_reason(status, reason)


def _compact_compiled_classification_reasons(
    rows: dict[str, dict[str, Any]],
) -> None:
    """Keep compiled review meaning and identity without repeated long prose.

    The exact human rationale remains in the pinned source review that produced
    the decision.  The registry retains a readable prefix and the exact digest
    of any unusually long decided rationale.  Generic open questions carry only
    their already-explicit epistemic state.  This is a compiled representation
    change: it does not alter status, evidence, refutation, applicability, or an
    obligation binding.
    """

    for object_id, row in rows.items():
        classifications = row.get("classification")
        if type(classifications) is not dict:
            raise ValueError(
                "PACKAGE_MIGRATION_COMPILED_CLASSIFICATION_INVALID:" + object_id
            )
        for kind, decision in classifications.items():
            if type(decision) is not dict or type(decision.get("reason")) is not str:
                raise ValueError(
                    "PACKAGE_MIGRATION_COMPILED_CLASSIFICATION_INVALID:"
                    + object_id
                    + ":"
                    + str(kind)
                )
            decision["reason"] = _compiled_classification_reason(
                decision.get("status"), decision["reason"]
            )


def _prepare_local_reviews_without_compiled_consequences(
    rows: dict[str, dict[str, Any]],
    previous: dict[str, dict[str, Any]],
) -> None:
    """Hide compiler-owned roles while independent local catalogs re-evaluate.

    A local review answers only what its owned source establishes in isolation.
    A consequence role is compiled later from the complete selected graph, so
    presenting that label to a local catalog creates a false label conflict on
    the next refresh.  Remove only roles carrying this compiler's exact marker;
    ``_apply_required_consequence_kinds`` later restores the role and its prior
    obligation bindings unless the current graph no longer requires it and a
    fresh source-owned independent review refutes it.
    """

    for object_id, prior in previous.items():
        row = rows.get(object_id)
        if row is None:
            continue
        classifications = prior.get("classification", {})
        if type(classifications) is not dict:
            continue
        for kind, decision in classifications.items():
            if (
                type(decision) is not dict
                or decision.get("status") != "APPLIES"
                or decision.get("reason")
                != _consequence_retention_reason(object_id, kind)
            ):
                continue
            if row["kind"] == kind:
                raise ValueError(
                    "PACKAGE_MIGRATION_CONSEQUENCE_PRIMARY_REVIEW_CONFLICT:"
                    + object_id
                    + ":"
                    + kind
                )
            row["specializations"] = [
                label for label in row["specializations"] if label != kind
            ]
            row["classification"][kind] = {
                "status": "UNRESOLVED",
                "reason": (
                    "Migration retains this applicability question. Static "
                    "ownership alone cannot refute a " + kind + " role."
                ),
                "evidence": [],
            }
            for obligation_id in [
                obligation_id
                for obligation_id in row["obligations"]
                if obligation_id.split("-", 1)[0] == kind
            ]:
                del row["obligations"][obligation_id]


def _owner_for_path(
    path: str, by_kind: dict[str, str], semantic_owners: dict[str, str] | None = None
) -> str:
    """Select one reviewed package object without guessing semantic roles."""
    if path in _HARNESS_PATHS:
        return by_kind["HARNESS"]
    if path in _CORE_SEMANTIC_PATHS:
        if semantic_owners is not None and path in semantic_owners:
            return semantic_owners[path]
        # Before the semantic catalog is explicitly installed, retain the old
        # VERIFIER owner instead of silently demoting audited core source to OBJECT.
        return by_kind["VERIFIER"]
    if path in _NAMED:
        legacy_owner = _NAMED[path][0]
        semantic_owner = (
            semantic_owners.get(path) if semantic_owners is not None else None
        )
        if semantic_owner is not None and semantic_owner != legacy_owner:
            raise ValueError("PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_RESERVED_PATH")
        # A semantic catalog may take over an established named group only
        # under the same stable object ID.  With no installed catalog, the
        # legacy route remains the exact backward-compatible fallback.
        return semantic_owner or legacy_owner
    if semantic_owners is not None and path in semantic_owners:
        return semantic_owners[path]
    fallback_kind = _SEMANTIC_DOMAIN_FALLBACK_KINDS.get(path)
    if fallback_kind is not None:
        return by_kind[fallback_kind]
    implementation_kind = _DOMAIN_IMPLEMENTATION_KINDS.get(path)
    if implementation_kind is not None:
        return by_kind[implementation_kind]
    if path.startswith("src/verifier/domains/contracts/"):
        stem_kind = Path(path).stem.split("_", 1)[0].upper()
        return by_kind.get(stem_kind, by_kind["OBJECT"])
    if path.startswith("src/verifier/runtime/"):
        return by_kind["VERIFIER"]
    marker_owner = _marker_lineage_owner(path)
    if marker_owner is not None:
        return marker_owner
    return by_kind["OBJECT"]


def _marker_lineage_owner(path: str) -> str | None:
    """Map proposed marker-lineage evidence files to their owning objects."""
    if path.startswith(".vstd/instance-evidence/proposed-marker-lineage/"):
        if path.endswith(".certificate.json"):
            return "vstd-current-marker-lineage-certificates"
        if path.endswith(".policy.json"):
            return "vstd-current-marker-lineage-policy-inputs"
        if path.endswith(".request.json"):
            return "vstd-current-marker-lineage-request-inputs"
    if path.startswith("docs/verification/marker-lineage-"):
        if "certificate" in path:
            return "vstd-current-marker-lineage-certificates"
        if "policy" in path:
            return "vstd-current-marker-lineage-policy-inputs"
        if "request" in path:
            return "vstd-current-marker-lineage-request-inputs"
    return None


def _require_reserved_source_owners(semantic_owners: dict[str, str], by_kind: dict[str, str],
                                    protected_harness_spec: object | None) -> None:
    """Accept only existing stable identities where the source reservations overlap."""
    protected_paths = set(protected_harness_spec.owned_paths) if protected_harness_spec is not None else set()
    if (set(_HARNESS_PATHS) - protected_paths).intersection(semantic_owners):
        raise ValueError("PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_RESERVED_PATH")
    for path in set(_DOMAIN_IMPLEMENTATION_KINDS).intersection(semantic_owners):
        canonical_owner = by_kind.get(_DOMAIN_IMPLEMENTATION_KINDS[path])
        if canonical_owner is None or semantic_owners[path] != canonical_owner:
            raise ValueError("PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_RESERVED_PATH")
    for path in set(_NAMED).intersection(semantic_owners):
        if semantic_owners[path] != _NAMED[path][0]:
            raise ValueError("PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_RESERVED_PATH")


def _semantic_owner_index(semantic_specs: tuple) -> dict[str, str]:
    """Index only uniquely owned paths; duplicate catalog claims are invalid."""
    owners: dict[str, str] = {}
    for spec in semantic_specs:
        for path in spec.owned_paths:
            if path in owners:
                raise ValueError(
                    "PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_PATH_AMBIGUOUS"
                )
            owners[path] = spec.object_id
    return owners


def _require_unique_semantic_execution_owner(
    implementation: str,
    owner: str,
    rows: dict[str, dict],
) -> dict:
    """Require the catalog owner to be the sole current owner of source bytes."""
    if owner not in rows:
        raise ValueError("PACKAGE_MIGRATION_EXECUTION_SEMANTIC_OWNER_INVALID")
    surface = "file:" + implementation
    actual = [
        identifier
        for identifier, row in rows.items()
        if surface in row.get("surfaces", [])
    ]
    if len(actual) > 1:
        raise ValueError("PACKAGE_MIGRATION_EXECUTION_SEMANTIC_OWNER_AMBIGUOUS")
    if actual != [owner]:
        raise ValueError("PACKAGE_MIGRATION_EXECUTION_SEMANTIC_OWNER_INVALID")
    return rows[owner]


_TEST_ROLE_CENSUS_FILES = {
    "tests/test_package_original_kind_catalog_scripts_examples.py",
    "tests/test_package_semantic_ownership_scripts_examples.py",
    "tests/test_package_semantic_ownership_tests_fixtures.py",
    "tests/test_package_semantic_review_partitions.py",
}


def _test_role_source_identity(path, raw):
    # Only the positive VERIFIER role is reviewed on this source shape. The
    # independent inventory tests still check every actual digest and byte count.
    if path in _TEST_ROLE_CENSUS_FILES:
        raw = re.sub(rb"(?<=\t)[0-9]+(?=\t[0-9a-f]{64}\b)", b"SIZE", raw)
        raw = re.sub(rb"(?<=, )[0-9]+(?=, '[0-9a-f]{64}')", b"SIZE", raw)
        raw = re.sub(rb"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", b"DIGEST", raw)
    return bytes_digest(raw)


_TEST_VERIFIER_REOPENINGS = {
    "vstd-test-namespace-admission-regressions": ("sha256:5ae6efbef18f47b709ba88399a79ce9f6bf0ea9d72955925e570c9465870a81b", {
        "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
        "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
        "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
        "tests/test_package_semantic_review_operations.py": "sha256:312722ce7c4f49f2539540014b59409c8b93f194876f34728b8deef2b1d90050",
        "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
        "tests/test_package_source_contracts.py": "sha256:6c1937b6d3e1688d8f0440d29c5d8990b3d02a51ef1a94cbbf62a6371f7394c0",
    }),
    "vstd-test-polish-regressions": ("sha256:688381478f88e827a3a104a22df3456005cb464a6627d5635edb66ea0e4d4ea5", {
        "tests/test_build_self_polish_native_cases.py": "sha256:4eb2e61e4f10277ad9205b33a7bd8e55eafa7b97ad1a87dfd1c460f5813fd46a",
    }),
    "vstd-test-runtime-execution-regressions": ("sha256:885205ab254bb2b6182881fd3201511b1f2b924d8f8fe003faa4adf3492f70f1", {
        "tests/test_package_ledger_execution.py": "sha256:505c52d0fb601cfcf6ea8a7419651d585c6b98d9745642c883eee221b6181dba",
    }),
}


_TEST_VERIFIER_REVIEWED_SUCCESSORS = {'vstd-test-namespace-admission-regressions': ('sha256:62341ea7b729dc6923452c758d0c36044a72dd27a2440af9d4b2122ebea1dc6e',
                                               {'tests/test_package_semantic_ownership_python_apps.py': 'sha256:6276c81ac9b0b7670113ff30d318cb8cb021744ffe4d114a6a03bc8ec1e9cdf0',
       'tests/test_manifest_gate.py': 'sha256:4bb8c75d882fad150ee2cda4dc76a46ba9bcc3ba05cfb68cc7b103b347a557c9',
                                                'tests/test_package_original_kind_catalog_scripts_examples.py': 'sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39',
                                                'tests/test_package_semantic_ownership_scripts_examples.py': 'sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c',
                                                'tests/test_package_semantic_ownership_tests_fixtures.py': 'sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e',
                                                'tests/test_package_semantic_review_admission.py': 'sha256:722f6c52e748459fbac0e14bd92008162323a032e232c309ea6356d2329c0e3f',
                                                'tests/test_package_semantic_review_partitions.py': 'sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525',
                                                'tests/test_package_source_contracts.py': 'sha256:2db1787fe60ca41f6ed570deff34a35aec72edd8aaaaaa7683ea041dd4585250'}),
 'vstd-test-polish-regressions': ('sha256:ec8fa9b57d8cf440deba7e0d5d552e5995f7a9e428e269523c5ac0ea62ad7fdb',
                                  {'tests/test_package_polish.py': 'sha256:8b1d8022c4e1f566c7c6139bed9b24885cf738a93360cba211d06cc07d75a3eb'})}

_TRANSACTION_TEST_VERIFIER_SOURCES = {
    "vstd-test-current-object-regressions": ("sha256:180f10c77cf98aac9a226d52b0ba45f5275e9bb7225ac58385baec2ebfdc481f", {
        "tests/test_agency_surface.py": "sha256:1bff45154e68440ff33563e826412ba39e1b2ce9bdac0a0a226188e993376e26",
    }),
    "vstd-test-governance-authority-regressions": ("sha256:ec637e3ee9a670813c55e4ae1679a4903469521f08ae752836a94f1b14b86de9", {
        "tests/test_package_policy_route_integration.py": "sha256:e1fe53eab1f404b7d39943ee9728687482c8c7adab31dec01111dc20521488b1",
    }),
    "vstd-test-namespace-admission-regressions": ("sha256:4b744aa4348041b92ca865b8fc876a50dd3b033ec0c60a56473335a84c1e39d5", {
        "tests/test_applicability_declaration_contract.py": "sha256:d6fdf8aa40d6be3eec5292a418305ef8256e3b909bd42fd9daac971d0f53baf3",
        "tests/test_manifest_gate.py": "sha256:7fac310204734837248dc24772466d3b3309856b9a7a2a9fbee666c8967e270e",
        "tests/test_package_contract_coverage.py": "sha256:d48d0e49d4b6b386f06f41b7868fe8fb88445c8e1a49ba55fbe4054aab3d8e6e",
        "tests/test_package_contract_profiles.py": "sha256:0c535dc67f95ee7f01736b51cb388b7ae48099f6897ff6f206c665d2b2d6fb75",
        "tests/test_package_harness_applicability.py": "sha256:e1cb7755b1fded7221484142041e6bf1425d2180879eedf05df87a634f64a339",
        "tests/test_package_original_kind_catalog.py": "sha256:a5e1d20f79c4e307a9e04564d2ce75ba2ae8a2ed88b4a11de67be195b1eabaed",
        "tests/test_package_original_kind_catalog_repository_assets.py": "sha256:d3259ec5eb467f05d6eb436fee96fc13503fba6936fd5c57f61374b4e5599845",
        "tests/test_package_original_kind_catalog_retained.py": "sha256:5c0035f6573a0037e4cf28db46f4720b7a74064b708e002625e90323a7147baa",
        "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
        "tests/test_package_polish_asset_source_review.py": "sha256:722cc234352e48b86fbeea1d50e13a5c8cb82140d16f70ddfb2e29726aa56385",
        "tests/test_package_semantic_ownership.py": "sha256:8615fecb19a77912d2d934e5e32093a52ba8577f907021e5a49c2a17938b4b50",
        "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
        "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
        "tests/test_package_semantic_review_core.py": "sha256:db8d652a10f9daad2922f00478338295c358e39981521370e30f4b4cb01794c0",
        "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
        "tests/test_package_source_contracts.py": "sha256:378d5ea550c7c8a0fe73d953e2164d314fe8fc99254e0ce200a1ca66a0c6b442",
        "tests/test_packaging_current_owner_source_review.py": "sha256:ad00a2a0ce6860095139cb0be4f8ae33d8be6a8914b6dabcd359e509efb7b4b1",
    }),
    "vstd-test-runtime-execution-regressions": ("sha256:f353c5b0bf087a0e770d35c95393e9eed6bcb42a0fe906e438a4d10eb93248e6", {
        "tests/test_package_ledger_execution.py": "sha256:97395dd8aa45f145a58cf4b42a232db2e29753483786d3643b1fc596a5a99b9b",
        "tests/test_package_transaction_execution.py": "sha256:dd00fa6231deef271f83737fb9693c22ebfcebfc9d76e4ff6d0d40a11568c064",
    }),
}


_HARNESS_ADMISSION_TEST_SOURCES = {
    # Historical record: the re-pin helper moved this to the MODEL-3.2 bytes in
    # 75f7a0e; it is restored to the value this transition was reviewed at.
    "tests/test_package_harness_applicability.py": "sha256:9e0c96394c423947f40526a7366d6a7f5b58868efdb0734b1716198079aa9870",  # predecessor pin
    "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
    "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
    "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
    "tests/test_polish0_interface_adversary.py": "sha256:87829bb5c4e40fa32f0e33c08c67c5601405bdf095beed7c438ca0e89e79b833",
}


_DOCUMENTARY_ADMISSION_TEST_SOURCES = {
    "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
    "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
    "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


_PROVENANCE_ADMISSION_TEST_SOURCES = {
    **_DOCUMENTARY_ADMISSION_TEST_SOURCES,
    "tests/test_package_contract_coverage.py": "sha256:d7731281e3484fa199ef87df79a61eeb14013ce8a1c64214c63119fc93656f04",
}


_MEASUREMENT_CENSUS_TEST_SOURCES = {
    "tests/test_package_source_profile_pending.py": "sha256:e8a102970625f695930e1336dab4ccb1d11543c12c3eda85929aebea82802804",
    "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
    "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
    "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


_POLICY_SCOPE_CENSUS_TEST_SOURCES = {
    "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
    "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
    "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


_ASSET_SCOPE_CENSUS_TEST_SOURCES = {
    "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
    "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
    "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


_JOURNAL_ATOMIC_TEST_SOURCES = {
    "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
    "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
    "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
    "tests/test_package_manifest_refresh_recovery.py": "sha256:df18dfd2c14ba9705b70697ca15af572f1bc0de6658b37c3df49a0038704565e",
}


_REVIEWED_PACKAGE_REPAIR_TEST_SOURCES = {
    ("vstd-test-namespace-admission-regressions", "sha256:fe2216ac22d771da97bc04a7b216e210c3ef7712e6b8365e1c4886bff81c455c"): {
        "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
        "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
        "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
        "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
        "tests/test_package_source_profile_pending.py": "sha256:25836966c18e21025702d3f7b0e3f039c2c387c3ff9d9fbcb31bf7a76cd8558f",
    },
    ("vstd-test-namespace-admission-regressions", "sha256:3b9836ace110bcc6aaaf9f2859c30729e0b6e504720e7c81b5e5f1172c5adab9"): {
        "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
        "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
        "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
    },
    ("vstd-test-runtime-execution-regressions", "sha256:c66aabcb56c1a9d4c78736b55abd967962a8d02dc733ef6a86a9b99e27b0c4f2"): {
        "tests/test_delegated_worker_exchange.py": "sha256:38fa927e5cc3825f54ed4775534f3749c10053af5e0fa7c9145b86e21bf2301f",
    },
    ("vstd-package-self-polish-assets", "sha256:5a9991e91eadfe29b42af1492180a4f5bb10b30e28bbd201ec31176f9871661c"): {
        "src/verifier/standard/SELF_POLISH_TIERS.md": "sha256:d4ddd9df7cdf52a47a253f66a942e370c04c49cde5834f5db106e39476c69895",
    },
    # The Tier 3 specimen test expects the MODEL-3.2 positive case to follow the
    # declared Linux backend's availability; the VERIFIER answer is unchanged.
    ("vstd-test-polish-regressions", "sha256:94b2ec1ac1a5017212c97e3a5c99b678f55380f75893257e9a9de62be2da70ca"): {
        "tests/test_self_polish_native_tier3_cases.py": "sha256:977047781cbd97ae834c514e67d8ded614ba73970f86de513f25c209a82bc4a8",
    },
    # The MODEL-3.2 hardware tests add the Linux address-space backend cases and
    # make the Windows-logic cases portable; the VERIFIER answer is unchanged.
    ("vstd-test-current-object-regressions", "sha256:96d6c716f772fe9c2f870bb2786c963115a9d8b6b342d60f65fe043117232257"): {
        "tests/test_current_model_hardware_observation.py": "sha256:b2636e41fe0ea18620ac1688f4667d019426cbc34b439f8bb9a9262d4bf516e9",
    },
    # The MODEL-3.2 statics bullet now names the declared Windows or Linux
    # backend; the owner's VERIFIER answer and evidence set are unchanged.
    ("vstd-package-self-polish-assets", "sha256:f21ef3c589fc6dd1c07dae928b299f9ffe68f562a2f05f840443b1fe18912a7f"): {
        "src/verifier/standard/SELF_POLISH_STATICS.md": "sha256:45f2dadad1966d48213322ef785aa1b03d18f398decad7a7096157c65951a1f5",
    },
    ("vstd-test-namespace-admission-regressions", "sha256:6331feea4c205bd1bc215bbb0a63691f6c7f93292c27887f2859e540e9cfcfa3"): {
        "tests/test_namespace_closure.py": "sha256:883bcef76cc9e91f7b63ce9857c9bbc461ba15d4aa3cc423f6b650d1615dc35d",
        "tests/test_package_source_profile_pending.py": "sha256:30b67fa575cf83a3e9efd39e74199b23a7aa552c3773f180fad3b6a56dc42181",
        "tests/test_polish0_interface_adversary.py": "sha256:2045a0759b254c59db0c2b3ede90767678778b3504384620f686a8d6c704d831",
    },
    ("vstd-test-polish-regressions", "sha256:a49a5abbaa2b94065c875593d123bd2447c978eb3f15ca9779a91e820a1cbbe0"): {
        "tests/test_build_self_polish_native_cases.py": "sha256:d6b3a3ad0b3c1d3f957a7629367841d48e6318e33be0c88748a93572324cc352",
        "tests/test_polish_findings.py": "sha256:1896edc44997760e4f43e1c62593ab9202bdc0587985ccc253d75da12b0a7d62",
        "tests/test_self_polish_tiers.py": "sha256:92c5c9c9dd992f83ce739990c92284ff1a3c63bf70c2afaab438f3473c38f516",
    },
    ("vstd-test-release-publication-regressions", "sha256:c7f67d6514bd1b63da182decb7df93a1fddcb3db2a7ebbbbe0c544f633dd677a"): {
        "tests/test_presentation_surface.py": "sha256:9ec35bbb8cce337b0e1605d257f19b733aec9cbae1511c4610e6aecbc4fc6954",
    },
}


_B4C_ADMISSION_TEST_SOURCES = {
    **_POLICY_SCOPE_CENSUS_TEST_SOURCES,
    "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
}


_454C_HARNESS_ADMISSION_TEST_SOURCES = {
    **_B4C_ADMISSION_TEST_SOURCES,
    "tests/test_package_source_profile_pending.py": "sha256:a8e7a8d9efecadf427f1ef9a3a9f35595f8d0eeac6cd56f568e466fc9f0f5fc6",
}


_R8_REQUIRED_FAMILY_ADMISSION_TEST_SOURCES = {
    **_B4C_ADMISSION_TEST_SOURCES,
    "tests/test_package_contract_coverage.py": "sha256:f5626d45bbe09395ac4160c184850bf7bde54a7196072e37663a9faaea956207",
}


_AUTHORED_FAMILY_VISIBILITY_ADMISSION_TEST_SOURCES = {
    **_B4C_ADMISSION_TEST_SOURCES,
    # Historical record: the re-pin helper moved this in 249ef16; restored to
    # the value this transition was reviewed at.
    "tests/test_package_contract_coverage.py": "sha256:31fad274dd8222809502ca1d2f9a27ce491d3e9fc0faadde85eb57f7c74c4ef8",  # predecessor pin
}


_RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES = {
    "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
    "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
    "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


_RECIPROCAL_TEST_FIXTURE_ADMISSION_SOURCES = {
    **_RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES,
    "tests/test_package_source_profile_pending.py": "sha256:2d2910c01528e2f4d200a63c8b1d48334a9fd897b27be1487b7e62c2eb3ce61e",
}


_PAIRED_FIXTURE_LAUNCH_ADMISSION_SOURCES = {
    "tests/test_package_original_kind_catalog_scripts_examples.py":
        _RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES["tests/test_package_original_kind_catalog_scripts_examples.py"],
    "tests/test_package_semantic_ownership_scripts_examples.py":
        _RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES["tests/test_package_semantic_ownership_scripts_examples.py"],
    "tests/test_package_semantic_review_partitions.py":
        _RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES["tests/test_package_semantic_review_partitions.py"],
    "tests/test_package_source_profile_pending.py": "sha256:93f4afcd29fc63a9183b47a7f86beb6a1b51f4987f06656bead7e4577121d384",
}


_PAIRED_FIXTURE_LAUNCH_CENSUS_ADMISSION_SOURCES = {
    **_PAIRED_FIXTURE_LAUNCH_ADMISSION_SOURCES,
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        _RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES["tests/test_package_semantic_ownership_tests_fixtures.py"],
}


# The MODEL-3.2 Linux backend adds one reviewed child launch (the harness test
# now counts 47 rows and names it) and re-pins two census tests.  The
# admission-test VERIFIER answer is unchanged.
# Proven absence counts: the coverage test adds one closure case; the two census
# tests only re-pin.  The admission-test VERIFIER answer is unchanged.
_PROVEN_ABSENCE_ADMISSION_TEST_SOURCES = {
    "tests/test_package_contract_coverage.py":
        "sha256:3664d63c6c4e839fb42fce2b1175f6694e525e888f05f12b206f7109154a51ef",
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


# The Tier 4 CLOSURE replay re-pins the two census tests only.  The
# admission-test VERIFIER answer is unchanged.
_TIER4_CLOSURE_REPLAY_ADMISSION_TEST_SOURCES = {
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


# The cumulative polish-prefix test adds the Tier 4 execution-prefix case: a
# fresh CLOSURE replay is accepted and static, tampered or missing replays are
# refused.  The polish-test VERIFIER answer is unchanged.
_TIER4_CLOSURE_REPLAY_POLISH_TEST_SOURCES = {
    "tests/test_package_polish_cumulative_graph.py":
        "sha256:c64a7b74e1378f269dee59418a65081e45ef127c726ab1e0a2630e012a8b6d1c",  # predecessor pin
}


# Exact-input polish reuse re-pins the two census tests only.  The
# admission-test VERIFIER answer is unchanged.
_POLISH_REUSE_ADMISSION_TEST_SOURCES = {
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


# The cumulative polish-prefix test adds the exact-input reuse cases: an
# unchanged rerun returns the retained report without executing, changed
# inputs, altered entries, inner stores, transient or free-text blockers and
# an expired worker authority all run fresh.  The polish-test VERIFIER answer
# is unchanged.
_POLISH_REUSE_POLISH_TEST_SOURCES = {
    "tests/test_package_polish_cumulative_graph.py":
        "sha256:590910868cadc279dd39febc186e6aeca68713611b9246d9f8dfc53f674a6879",
}


# Scoped polish runs re-pin the two census tests only.  The admission-test
# VERIFIER answer is unchanged.
_SCOPED_POLISH_ADMISSION_TEST_SOURCES = {
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


# The cumulative polish-prefix test adds the scoped-run and exact-bytes
# closure-name cases; the Tier 1 ledger test expects the installed route
# inventory after the MODEL-3.2 Linux backend renamed one route's scope.  The
# polish-test VERIFIER answer is unchanged.
_SCOPED_POLISH_POLISH_TEST_SOURCES = {
    "tests/test_build_self_polish_tier1_ledger.py":
        "sha256:38b180db2a51b64d23fafd5b86ec734f76d712614d65cd560279377006f6be1a",
    "tests/test_package_polish_cumulative_graph.py":
        "sha256:5ecef426610defc66bdc1662234aa0a0439e984c75fc6ec3998b1dc590fe4636",
}


# The per-census import-closure memo re-pins the two census tests only.  The
# admission-test VERIFIER answer is unchanged.
_CLOSURE_MEMO_ADMISSION_TEST_SOURCES = {
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


# The cumulative polish-prefix test adds the import-closure memo case: the
# memo keeps every answer and a changed byte is still refused.  The
# polish-test VERIFIER answer is unchanged.
_CLOSURE_MEMO_POLISH_TEST_SOURCES = {
    "tests/test_package_polish_cumulative_graph.py":
        "sha256:aace6dc986f61a7aaa6b221f7d54510e1f3f9cfa90ddce62e1e15c870c9b3fb5",
}


# The gate catalog and source-route tests expect the 152 source routes of Tiers
# 1 to 4 (aa0796b added the Tier 4 route), the native-case review test expects
# the generator's literal x86_64 reference machine (75f7a0e), and the two census
# tests are re-pinned.  The admission-test VERIFIER answer is unchanged.
# The reviewed census re-pin moves the test-fixture census test's exact-byte
# inventory and current-row table to the bytes reviewed in
# verifier-pr53/census-drift-review.md (no owner, kind, mapping or declaration
# changed).  The admission-test VERIFIER
# answer is unchanged.
_CENSUS_REPIN_ADMISSION_TEST_SOURCES = {
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
}


# The symbol-closure import index re-pins the two census tests only.  The
# admission-test VERIFIER answer is unchanged.
_IMPORT_INDEX_ADMISSION_TEST_SOURCES = {
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


# The cumulative polish-prefix test adds the symbol-closure cases: every indexed
# import answer equals the full module walk on every source, and the kept inert
# class answer equals a fresh one.  The polish-test VERIFIER answer is unchanged.
_IMPORT_INDEX_POLISH_TEST_SOURCES = {
    "tests/test_package_polish_cumulative_graph.py":
        "sha256:f3170fee16381acb0af10171703a71b9a920678a850fba87b70084fa37de8113",
}


# The unreviewed proven-absence replay (agent-added, Claude 2026-12-25, not yet read
# by Tyler) re-pins the test-fixture census row of the cumulative test only.  The
# admission-test VERIFIER answer is unchanged.
_ABSENCE_REPLAY_ADMISSION_TEST_SOURCES = {
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


# The cumulative polish-prefix test adds the unreviewed proven-absence cases: only an
# unanswered role is replayed and the selected row is restored, and only a
# DOCUMENTED receipt for this census counts.  The polish-test VERIFIER answer is unchanged.
_ABSENCE_REPLAY_POLISH_TEST_SOURCES = {
    "tests/test_package_polish_cumulative_graph.py":
        "sha256:21efd4e173a7972d92c853ef7c5f4803f68b2e70fb3cf8b079c597b8728c11bb",
}


# The joined closed-effect audit (agent-added, Claude 2026-12-26, not yet read by Tyler)
# appends its cases to the admission refutation test and updates one assertion there to
# name the helper's LEDGER boundary call; the two census tests are re-pinned.  No test
# is removed or weakened, and the admission-test VERIFIER answer is unchanged.
_JOINED_AUDIT_ADMISSION_TEST_SOURCES = {
    "tests/test_namespace_refutation_admission.py":
        "sha256:592a03d97a05b52f1e665ce17b793cce33892faea9373f52e6a495949e8dce66",
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  The joined audit's soundness
# repair and presets append their cases to the admission refutation test and change one
# existing case, whose new twin keeps the property it guarded (a call inside an inert
# constructor's arguments still runs); the two census tests are re-pinned.  No test is
# removed or weakened, and the admission-test VERIFIER answer is unchanged.
_PRESET_ADMISSION_TEST_SOURCES = {
    "tests/test_namespace_refutation_admission.py":
        "sha256:148ff9d8554d7065d706d268064b66aaa8c7b9ea45355cbeaa4c66ce9703f567",
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}

# Agent update (Claude, 2026-12-27), not yet read by Tyler.  The computed-name write bound
# and three readings append their cases to the admission refutation test and rewrite two
# test helpers with fixed name lists (one test's table becomes a tuple, one replaces a
# looped list of names with a literal tuple); the two census tests are re-pinned.  No test
# is removed or weakened, and the admission-test VERIFIER answer is unchanged.
_WRITE_BOUND_ADMISSION_TEST_SOURCES = {
    "tests/test_namespace_refutation.py":
        "sha256:4899766ca1309a80981b81c26772b578ea92c2697764e5121a28bcb9cafaa584",
    "tests/test_namespace_refutation_admission.py":
        "sha256:c6be641618d96437efed4947a66f32d57ce02759f3fd1e8b97b8d6965e3261be",
    "tests/test_package_namespace_migration.py":
        "sha256:cb6ac73904a08f22a61d8f0a436451d6ff47f9a26426382f8a9cc59a8e3ad88e",
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}

# Agent update (Claude, 2026-12-27), not yet read by Tyler.  The speed work (saved results
# and reuse; same verdicts) appends its cases to the admission refutation test; the two
# census tests are re-pinned.  No test is removed or weakened, and the admission-test
# VERIFIER answer is unchanged.
_SPEED_ADMISSION_TEST_SOURCES = {
    "tests/test_namespace_refutation_admission.py":
        "sha256:62647c60fe32a21423705435be55f3de51552434438a3915c12eda5e8a87b55d",
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}

# Agent update (Claude, 2026-12-27), not yet read by Tyler.  The saved-result tests now
# probe module data defined in the test file itself instead of importing a module that
# only exists while a test runs, so every import of the file resolves; the census tests
# are re-pinned.  No test is removed or weakened.
_STATIC_PROBE_ADMISSION_TEST_SOURCES = {
    "tests/test_namespace_refutation_admission.py":
        "sha256:73e0bedbb074df96644e5e54841318954774ec0d56ea97daaaff0c15e4fd1ee3",
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}

_TIER4_COUNT_ADMISSION_TEST_SOURCES = {
    "tests/test_manifest_gate.py":
        "sha256:c531f9f1a390975e075fd7ff58add58c360c1fcc7524e8855470ea231f23c3e1",
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
    "tests/test_package_semantic_review_scripts.py":
        "sha256:cb44fd376b50006b23ff46a9a0375ed7adbdc597cc4ea1296d17658d0f731897",
    "tests/test_package_source_contracts.py":
        "sha256:987a9ea2755c6d2f562eeedb78df8be9db4e1758f9dd2de12f9cabc0d6537536",
}


_MODEL_HARDWARE_LINUX_ADMISSION_TEST_SOURCES = {
    "tests/test_package_harness_applicability.py":
        "sha256:a4b68dc9970790745c313632d49a9f863a9f7056ca821520c5410133a2929d9a",
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
}


_SEMANTIC_ADMISSION_REPAIR_TEST_SOURCES = {
    **_RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES,
    "tests/test_package_admission_semantic_review_replay.py": "sha256:779901a58578f87f7f8f3726607934c5209310b8229de5749fe4e7a71b1252e5",
    "tests/test_package_source_profile_pending.py": "sha256:dd7079bfe78dc1f2d5b8b1c1012049e24a7d53435365cfbb094bf2b9b6813761",
    "tests/test_package_original_kind_catalog_retained.py": "sha256:42ab466f3a3c42d7525a0dca1bd30aa81a30f08aed8626579d016e55f7b85faa",
}


# BEGIN content-coordinate test transitions (generated; every value is a digest of current bytes)
_CONTENT_COORDINATE_CONFTEST = "sha256:1d4bdb24a2916b45d169c0deb2fb6269a4e623755723fe6d0ca281108a5bc7e1"
_CONTENT_COORDINATE_ADMISSION_TEST_SOURCES = {
    "tests/test_package_manifest_refresh.py":
        "sha256:5e6cbd4b5da6465d8ec31bff54a11d0adabb8376ed1aad7ab98a04dbb3545f13",
    "tests/test_package_polish_asset_source_review.py":
        "sha256:4519183e6b44b953df8cb223de3ba1d83252a17334844976dec9621dab23432f",
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
    "tests/test_package_semantic_review_partitions.py":
        "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
    "tests/test_package_source_profile_pending.py":
        "sha256:d2c89430703cde6c62ed3d4665f4713fa4f3cf255a3b0f90f3ce2faceaab06bb",
    "tests/test_packaging_current_owner_source_review.py":
        "sha256:db000e6bbf240475b2492f49eb594bdf1c098499486b2f3a8b0737413ef95b57",
}
_CONTENT_COORDINATE_RUNTIME_TEST_SOURCES = {
    "tests/test_delegated_worker_exchange.py":
        "sha256:ffbb945c4b4bb3e4168a1a67f14695e4976ad87141933a84be5d45e0f1465744",
    "tests/test_package_protocol_execution.py":
        "sha256:70930487586cd1aa63fbd74c60ec295bd3bab8890f56b719ea709798279244a3",
}
# END content-coordinate test transitions

# The Tier 4 import-closure source route grows the source-route catalog, so the
# fixture test's recorded current-source-rows digest constant is updated.  No
# test case, selection or assertion changes, so the census-normalized test-role
# identity is the one already reviewed for the content-coordinate transition.
_TIER4_CLOSURE_ADMISSION_TEST_SOURCES = {
    "tests/test_package_semantic_ownership_tests_fixtures.py":
        "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
}


# Agent update (Claude, 2026-12-27), not yet read by Tyler.  Two test helpers now name the
# attributes they replace as literals (a tuple of the seven engine names; one branch per
# family's reader, asserted equal to the reader's own name), so the joined audit can bound
# those writes.  Each role answer of the two owning suites is carried with only the edited
# test's evidence rebound; no answer changes.
_WRITE_BOUND_GOVERNANCE_ROUTES = {
    "tests/test_package_policy_enforcement_routes.py":
        "sha256:4683f34fd9cf6bf9fc96217fc5ee60472b6c592c55c518af5f739e2b45bfdd32",
}
_WRITE_BOUND_RUNTIME_NATIVE_CHILD = {
    "tests/test_native_child_capacity_fail_precedence.py":
        "sha256:d1e715001d50f2e8e68b248e5378340cf043113fe5b074fa798a87678bdfe494",
}
_WRITE_BOUND_TEST_ROLE_PRIORS = {
    "vstd-test-governance-authority-regressions": (_WRITE_BOUND_GOVERNANCE_ROUTES, {
        "ACTUATOR": "sha256:f13007a193f35ed6465e7ab975ca755db7657e3f64a4ed8e82d1b4483da62a91",
        "CONTROLLER": "sha256:9284098792fc2dec293eac0612c90f0f6c2b48dafbe670a2e28091f9744d7aef",
        "MEASUREMENT": "sha256:d478d7e5641dd74d06dfd44065ce8bd9d793c511e5352142d7682df1ae6142d7",
        "POLICY": "sha256:b8f9060bbbc814cb2cc24950c9d14178e915fd24483824ee406711539cdea4e6",
        "PROTOCOL": "sha256:ef64637e2af69765407a9d1fc886a72305022b49111471603787b4f769cae2fb",
        "SENSOR": "sha256:1742e1ebbcaa076b89cfadc65781afd57df78080f82cb5242161915b6701d6f0",
        "TRANSACTION": "sha256:5225ec33d40fc0ca4a4dbd57f4693ebb5472715fbbc863e373795a2294d10d1c",
        "VERIFIER": "sha256:3b0335a8e6f194a9d491a7492206d232f157152c80b467357188f452cc12145e",
    }),
    "vstd-test-runtime-execution-regressions": (_WRITE_BOUND_RUNTIME_NATIVE_CHILD, {
        "ACTUATOR": "sha256:98583aff81920d1093e0edccb80ef351848e849ecafd96afb9f5ec7d49e17a22",
        "CONTROLLER": "sha256:8e9428887d329c6bffac753a6d409363fccfb3a9644550dcc6ab0c052338301c",
        "MEASUREMENT": "sha256:e3e213179e3f6a019b2d6368c2f230f73b177350ddac58de39669402af122a4f",
        "POLICY": "sha256:193119f7a7966e0cc2264f1227dde5937b89f52ec8295816f51e378bf8197554",
        "PROTOCOL": "sha256:5ed3b3c6dcbeac62d290439773f81bbac42a054fd1db4d85494474ac711183cb",
        "SENSOR": "sha256:58bb40eef3c4cd0c6ffcd71626ec5c749c15a9a4cace42de5c10af3cb2313017",
        "TRANSACTION": "sha256:ac358b53cedd4bacbdae53b2ee37c8d9d4a060a459a4350d4a4f368404de3504",
        "VERIFIER": "sha256:768d481e2b6d501ad3490a5c7bab922afd5580cb6acdd026c24baf8e9ba30669",
    }),
}


def _reviewed_test_primary_sources(owner, kind, prior, changed=None):
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:059f2e10782be54fb60c721f2a504e642fe13aab3bc0a178c97e55222a8d4903"
            and changed in (None, set(_STATIC_PROBE_ADMISSION_TEST_SOURCES))):
        return _STATIC_PROBE_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:304640f6c31536dbc7601128a7da90cef1edf82be612cb5787371681a314557b"
            and changed in (None, {"tests/test_namespace_refutation_admission.py",
                                   "tests/test_package_semantic_ownership_tests_fixtures.py",
                                   "tests/test_package_semantic_review_partitions.py"})):
        return _SPEED_ADMISSION_TEST_SOURCES
    carried = _WRITE_BOUND_TEST_ROLE_PRIORS.get(owner)
    if carried is not None and carried[1].get(kind) == prior:
        return carried[0] if changed is None or changed == set(carried[0]) else None
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:a0854b557ea075707c6e66b22bc875e47f15de72ab2a1da3493db467a8b37f0b"
            and changed in (None, set(_WRITE_BOUND_ADMISSION_TEST_SOURCES))):
        return _WRITE_BOUND_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:150532ebb25b993e56b5e78859cbb3c8bcef1c78ec41d2346930f1a1cea42734"
            and changed in (None, set(_IMPORT_INDEX_ADMISSION_TEST_SOURCES))):
        return _IMPORT_INDEX_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-polish-regressions" and kind == "VERIFIER"
            and prior == "sha256:da62e79551ea053fa42ccd7f441934b765c953b0be90784a8abb63a8069cb7f6"
            and changed in (None, set(_IMPORT_INDEX_POLISH_TEST_SOURCES))):
        return _IMPORT_INDEX_POLISH_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:95c66f245d36e65cb78ffa3ac0a212d3d8ca726466393170eb59640886dffb34"
            and changed in (None, set(_JOINED_AUDIT_ADMISSION_TEST_SOURCES))):
        return _JOINED_AUDIT_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:3f2c156c2fc2283068eb5e3a77ca501cd2c00197dd3ed120c6cc877cc9607a7c"
            and changed in (None, set(_PRESET_ADMISSION_TEST_SOURCES))):
        return _PRESET_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:6d9736deafc4257087603b6a97d0e3b8edbeebb7e4275d334fac10ff586959f8"
            and changed in (None, set(_ABSENCE_REPLAY_ADMISSION_TEST_SOURCES))):
        return _ABSENCE_REPLAY_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-polish-regressions" and kind == "VERIFIER"
            and prior == "sha256:655eb1461804f68e340b09d69174c3f264317f8e518c29e08e1bc1f1a9dfe6ad"
            and changed in (None, set(_ABSENCE_REPLAY_POLISH_TEST_SOURCES))):
        return _ABSENCE_REPLAY_POLISH_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:a8dfdfeaa8cc0295b0d3e1bd7798dd45f1b4755a99d25ed1ba0376655a368f61"
            and changed in (None, set(_CENSUS_REPIN_ADMISSION_TEST_SOURCES))):
        return _CENSUS_REPIN_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:254489e13be46a233c1afbfa1e2ddcc9f570245b96e1f4c32e2b1f7c2bca2770"
            and changed in (None, set(_TIER4_COUNT_ADMISSION_TEST_SOURCES))):
        return _TIER4_COUNT_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-polish-regressions" and kind == "VERIFIER"
            and prior == "sha256:6cbec3a94495d570e041faf7369b361f9f2e8d65ae608f5088d76290cfe1c2ee"
            and changed in (None, set(_CLOSURE_MEMO_POLISH_TEST_SOURCES))):
        return _CLOSURE_MEMO_POLISH_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:ba9a616bba7ac8e7265349c4881807df69974aba3caba946da28e1b890376c20"
            and changed in (None, set(_CLOSURE_MEMO_ADMISSION_TEST_SOURCES))):
        return _CLOSURE_MEMO_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-polish-regressions" and kind == "VERIFIER"
            and prior == "sha256:3361a44ca0a671f2cb5095b1918765d1292d8f2b02efcb87c4c333db2cbb3bcc"
            and changed in (None, set(_SCOPED_POLISH_POLISH_TEST_SOURCES))):
        return _SCOPED_POLISH_POLISH_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:4637bedbf2bb15cc3d07c1bfed662b0d970f3a9d8f808fcb4a8779dd1029890f"
            and changed in (None, set(_SCOPED_POLISH_ADMISSION_TEST_SOURCES))):
        return _SCOPED_POLISH_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-polish-regressions" and kind == "VERIFIER"
            and prior == "sha256:0b6a56f0526ff1f271de900e10c0618ac8512137239bb886a6e6d190a5a79b97"
            and changed in (None, set(_POLISH_REUSE_POLISH_TEST_SOURCES))):
        return _POLISH_REUSE_POLISH_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:8a74ebfcd58a63182d0c7dfe5b0029d30f201fa561322d01fa3703d81b5c9874"
            and changed in (None, set(_POLISH_REUSE_ADMISSION_TEST_SOURCES))):
        return _POLISH_REUSE_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-polish-regressions" and kind == "VERIFIER"
            and prior == "sha256:9a64577a218a8c390c261a49c3820e7eb3dd5530ce2212dbaec8e227b497a1a5"
            and changed in (None, set(_TIER4_CLOSURE_REPLAY_POLISH_TEST_SOURCES))):
        return _TIER4_CLOSURE_REPLAY_POLISH_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:46f55aa5e0c5848648a5cd18e1d26cc0e92e84956f933200820dce1811d562c9"
            and changed in (None, set(_TIER4_CLOSURE_REPLAY_ADMISSION_TEST_SOURCES))):
        return _TIER4_CLOSURE_REPLAY_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:35483dad1a680944a255473e58eb6c4f359eb14e6cbd89ddffc6878f5a0262b4"
            and changed in (None, set(_PROVEN_ABSENCE_ADMISSION_TEST_SOURCES))):
        return _PROVEN_ABSENCE_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:7a197be7c93aac031fec3e0e42a1b6f93b0bb9661bb2f00b136a03ecbbfbeb71"
            and changed in (None, set(_MODEL_HARDWARE_LINUX_ADMISSION_TEST_SOURCES))):
        return _MODEL_HARDWARE_LINUX_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:d5c53ae33c597e92145e0c598a9851d6c0a7de695556fd7b3d246ec8b268f10a"
            and changed in (None, set(_TIER4_CLOSURE_ADMISSION_TEST_SOURCES))):
        return _TIER4_CLOSURE_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:1c47d1a423c0ddd20e63abb0dcc4ef4ade1ccd3bcb52a7eb4c472d51f7610672"
            and changed == set(_SEMANTIC_ADMISSION_REPAIR_TEST_SOURCES)):
        return _SEMANTIC_ADMISSION_REPAIR_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:3412ce8aab8fa1fd8110d45f154dae0a3d2e75faae9b4c6f273a858f35b26942"
            and changed == set(_PAIRED_FIXTURE_LAUNCH_ADMISSION_SOURCES)):
        return _PAIRED_FIXTURE_LAUNCH_ADMISSION_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:3412ce8aab8fa1fd8110d45f154dae0a3d2e75faae9b4c6f273a858f35b26942"
            and changed == set(_PAIRED_FIXTURE_LAUNCH_CENSUS_ADMISSION_SOURCES)):
        return _PAIRED_FIXTURE_LAUNCH_CENSUS_ADMISSION_SOURCES
    if (owner == "vstd-test-runtime-execution-regressions" and kind == "VERIFIER"
            and prior == "sha256:92d8bbe148b9a68b4a7901cb1ca85154647f710341b727039004007fa8948ebe"):
        path = "tests/test_package_protocol_execution.py"
        if changed is None or changed == {path}:
            return {path: "sha256:8ccbe27682113a1db86c7fe4687028111f0029501406400527e384b46db97add"}
        return None
    if owner == "vstd-test-runtime-execution-regressions" and prior == "sha256:4da7e1fe6257ab85a436bea82540036f1b5d878565b7538f3013d29c9ad75205":
        path = "tests/test_accessibility_cli.py"
        return {path: "sha256:944906e693e6262cbb6dbcc5003459f851488c3637cdbd58c122bc3461f2b8e2"} if kind == "VERIFIER" and changed == {path} else None
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior in (
                "sha256:4b10212cde7470f92707afb34d855d88438f4cd22f6182cca86e957b52e8bd10",
                "sha256:ec313f26e4093e047f2145f3aac00a903283fe7c3bd798041ab89e02e309d94a",
                "sha256:14e08b0d21eb014056123ae17f912567b886769f5074ec07f1f5f0656c89a5ea",
                "sha256:7bef586bd61a7f5101eff11d366a0ebda60c312b7ebf9fc17a9678556d0a07eb",
                "sha256:d575a0c835c0b95a59597f0f0ee523f3f077ad87e51576fba641812c52e369e4",
                "sha256:f1fc9f951b22bee84fe8a9341166c01243a13fa49275b59cd956eb888f2ce085",
                "sha256:3419bfdfcac61b5e699641e5d53bf879a372ec40a87b8a79621a4384bbd45f7d",
                "sha256:6b780a8dae50f46208c56e734a199fe07618b5bd8001e819373553863c39a493",
                "sha256:c872382c620324226c8204f61a3dd891702352480c6793b7a1aba16d01b4f8a4",
                "sha256:1c47d1a423c0ddd20e63abb0dcc4ef4ade1ccd3bcb52a7eb4c472d51f7610672",
            )
            and changed == set(_RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES)):
        return _RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:4b10212cde7470f92707afb34d855d88438f4cd22f6182cca86e957b52e8bd10"
            and changed == set(_RECIPROCAL_TEST_FIXTURE_ADMISSION_SOURCES)):
        return _RECIPROCAL_TEST_FIXTURE_ADMISSION_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:8a25d13ffd9866582a14b016036e634139f6a810cd3d387bf56b0f254112b8e0"
            and changed == set(_AUTHORED_FAMILY_VISIBILITY_ADMISSION_TEST_SOURCES)):
        return _AUTHORED_FAMILY_VISIBILITY_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:b750cb5553889e3f752ac572a45d267009c497a1db4320b4ce5b26a51b6bb5cd"
            and changed == set(_R8_REQUIRED_FAMILY_ADMISSION_TEST_SOURCES)):
        return _R8_REQUIRED_FAMILY_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:a28599d6850849c9648d942d275dc2db922628c15d3ac395719e33babbb4d6ef"
            and changed == set(_454C_HARNESS_ADMISSION_TEST_SOURCES)):
        return _454C_HARNESS_ADMISSION_TEST_SOURCES
    if owner == "vstd-test-governance-authority-regressions" and prior == "sha256:052de5f5345932c2bd58e321eb364842826f0bd19430cb42f9ad3cdf890b60f8":
        path = "tests/test_package_policy_route_integration.py"
        if kind == "VERIFIER" and (changed is None or changed == {path}):
            return {path: "sha256:8344ee11b13f7afe3a7a107217f2ed0c275fbf539661b967dd83e369de49ae90"}
        return None
    if owner == "vstd-test-namespace-admission-regressions" and prior in (
            "sha256:c35597e0c201029b40a51c8165b485eb90365de9638258444d4982778a411b0d",
            "sha256:a28599d6850849c9648d942d275dc2db922628c15d3ac395719e33babbb4d6ef"):
        sources = _B4C_ADMISSION_TEST_SOURCES
        return sources if kind == "VERIFIER" and changed == set(sources) else None
    if owner == "vstd-test-runtime-execution-regressions" and prior == "sha256:633e38f46a2d194444a8202a779ddb0221731c7c04b86b2a4f26b784ee3566da":
        path = "tests/test_package_ledger_execution.py"
        if kind == "VERIFIER" and changed == {path}:
            return {path: "sha256:61251d4490e5c115a5e7728159a23b50aa63bf7e209fa1f3843109503cebe53b"}
        return None
    sources = _REVIEWED_PACKAGE_REPAIR_TEST_SOURCES.get((owner, prior))
    if kind == "VERIFIER" and sources is not None and (changed is None or changed == set(sources)):
        return sources
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER" and prior == "sha256:20f587042d0db204bf5194aac0e8bd12a2653cdfe7f0a6e6230cb9ab037e4d85"
            and changed == set(_JOURNAL_ATOMIC_TEST_SOURCES)):
        return _JOURNAL_ATOMIC_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:91f26edf0bfabb1a00d56253c7d5f69f98d68ca35a7a2432a2dff13f4789f29b" and changed == set(_ASSET_SCOPE_CENSUS_TEST_SOURCES)):
        return _ASSET_SCOPE_CENSUS_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:a39b282eec94bccd5bd080a257b0983859cf089b663a2c5d130d70348907a43c" and changed == set(_POLICY_SCOPE_CENSUS_TEST_SOURCES)):
        return _POLICY_SCOPE_CENSUS_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:8c80030d48c3bfde048663c9a108ba6db9fd4422bb5bb4c29f5d017e8809f5cf" and changed == set(_MEASUREMENT_CENSUS_TEST_SOURCES)):
        return _MEASUREMENT_CENSUS_TEST_SOURCES
    if (owner == "vstd-test-runtime-execution-regressions" and kind == "VERIFIER"
            and prior == "sha256:14e782e8bae02990fb707e427621c9c592e460a9aba7e02000e7080722bc4b05" and changed == {"tests/test_delegated_worker_exchange.py"}):
        return {"tests/test_delegated_worker_exchange.py": "sha256:263b2c14a0759d87def6fd0b02ba5ac40aa2a31fe691cd0ddb38cc45c173ef87"}
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:3a65672518c999d157566807ef0c09b70190ba543ff5cbf930aadadcfcb494a2"
            and changed == set(_PROVENANCE_ADMISSION_TEST_SOURCES)):
        return _PROVENANCE_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior in (
                "sha256:2582ee1811f504dff47ff3b10a5cc9d13b279c8d25391e38489c7c9fb025df6e",
                "sha256:e7abd79ad4eb00186ab7b8de4ec8b44aa3efa3f067d5c75667ff1f3d1c157bd8")
            and changed == set(_DOCUMENTARY_ADMISSION_TEST_SOURCES)):
        return _DOCUMENTARY_ADMISSION_TEST_SOURCES
    if (owner == "vstd-test-owner-source-review-corpus" and kind == "DATA"
            and prior == "sha256:15706793bb64fab563efba3e920a8708cc223bccc81eb41bb1a08b2eb32aeef8"
            and changed == {"tests/fixtures/packaging_current_owner_review/provenance.json"}):
        return {"tests/fixtures/packaging_current_owner_review/provenance.json":
                "sha256:050f11544d8b554b2b38004c7e45495089ce0014b8ae2336af428bfeefa5dd2f"}
    if (owner == "vstd-test-release-publication-regressions" and kind == "VERIFIER"
            and prior == "sha256:d2b6c118890f664d1cd3ca837d9e9e9b67841c1760dbc43ca24f5bfceed86142" and changed == {"tests/test_presentation_surface.py"}):
        return {"tests/test_presentation_surface.py": "sha256:d1577ea1e439b1deba7d0d5fcc737f92e4130207f30222366f9d80a470c976f3"}
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:edce115f7a02ec5e5bf8aee28c00fc07befd02bc6f5a1b3e1dea6c8728e86938"):
        if changed == set(_HARNESS_ADMISSION_TEST_SOURCES):
            return _HARNESS_ADMISSION_TEST_SOURCES
        current_context = {
            **_HARNESS_ADMISSION_TEST_SOURCES,
            "tests/test_package_source_profile_pending.py": "sha256:707db0874670c6cd9892ca04a1fe6e91747468c1703c6506eefebdb0ec819d96",
        }
        if changed == set(current_context):
            return current_context
        retained_context = {
            **current_context,
            "tests/test_package_source_profile_pending.py": "sha256:ac5f440ffccc8ec5e00edd6c4ab480deb0e8f315f9445746c375fd4ba86b5a8c",
            "tests/test_package_original_kind_catalog_retained.py": "sha256:91fb2fe64d0f6d3b84850da6b4e95a6d87d319b6bf0dd8a6dd2c919fec3a9206",
        }
        if changed == set(retained_context):
            return retained_context
    if (owner == "vstd-test-namespace-admission-regressions" and kind == "VERIFIER"
            and prior == "sha256:1936d83b573f92a923e06e2133eb614992e5c57d39d977989bd901a238124821"
            and changed == set(_CONTENT_COORDINATE_ADMISSION_TEST_SOURCES)):
        return _CONTENT_COORDINATE_ADMISSION_TEST_SOURCES
    if kind == "HARNESS" and owner == "vstd-test-fixture-harness":
        if (prior == "sha256:e0856e2d6d43e38306c2c1666eef1ddf421125a0edbd7cf33fe7085a8c3004fe"
                and changed in (None, {"tests/conftest.py"})):
            return {"tests/conftest.py": _CONTENT_COORDINATE_CONFTEST}
        if prior == "sha256:7fff872636d0d7fb3e32c8820591c0f450e455d9b620b323e1a01f9a8a07d584" and changed in (None, {"tests/conftest.py"}):
            return {"tests/conftest.py": "sha256:08a496182295c0411b3af8514e9af54499ed6899dbd3badf989d235f2b62a7ad"}
        if prior == "sha256:65f3ddc3baf4adc4c8e537080a5875410662a4c458bad1310edb3b7c6ed5b1c0":
            return {"tests/conftest.py": "sha256:93c3a1050a70fd2390b4cbf8f8b180f341d4fa06829a37c9e396ca12f8a3c0d8"}
    if kind == "VERIFIER":
        return _reviewed_test_verifier_sources(owner, prior)
    return None


_RETAINED_REQUEST_TEST_VERIFIER_SOURCES = {
    "vstd-test-current-object-regressions": ("sha256:70bc5bf5b839a7b8cb726519b8e9669030037c4746c8cc543f5beaae4f689c1d", {
        "tests/test_agency_surface.py": "sha256:569f986c6b91b9cf9d198493a2698337630b209bfc9983f525c65e0cb9904d88",
    }),
    "vstd-test-governance-authority-regressions": ("sha256:b95c00fe977ef8da64434c984193f49d053d0177b878691dffbfde400e751b60", {
        "tests/test_package_policy_route_integration.py": "sha256:4988cbb8e295b47aa18cdba59755df77be8085d02f93229195101c0586a10885",
    }),
    "vstd-test-namespace-admission-regressions": ("sha256:415835076483ef182bf48a0d76173c341e51599644e0cf5be7e5f9a5ca890da2", {
        "tests/test_applicability_declaration_contract.py": "sha256:f3465756ae83f2f739cc1e291be099c2e7393a45f616bc37ce767da3bb9821ee",
        "tests/test_manifest_gate.py": "sha256:a7904436966f97a3bea50caea28e3c33e5fe78459e7d17f8385ef3b7cd47fee1",
        "tests/test_package_contract_coverage.py": "sha256:5270b096e31f0ce1ea65399b749de0b2b8d1a73a9797753dc628cf7b02bdb40a",
        "tests/test_package_contract_profiles.py": "sha256:450317905ea4855b04971b094afc71071989c966beeda28506ea9dc3934088da",
        "tests/test_package_harness_applicability.py": "sha256:5e49f23f2e7585f40fdb75e87d53d729cad31fef7a8c50016a1fb60ab3f36a8b",
        "tests/test_package_kind_requirements.py": "sha256:ea1cf8030d6cd413862da8baab682f83d1582f49d80f21ae8164a55193f3033d",
        "tests/test_package_original_kind_catalog_repository_assets.py": "sha256:33b76161275968691a2e58d06b6d4732273d599697c95645f719923f76105c26",
        "tests/test_package_original_kind_catalog_retained.py": "sha256:33f22f08d1b955c807197f04ec7d52fc075c4ff99b1d74f4b982ac71f35ad1c9",
        "tests/test_package_original_kind_catalog_runtime.py": "sha256:2c0912df5efa43980ea6f88c24cadffc42777ccf4bc7256fcbb5e0e0d14138e9",
        "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
        "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
        "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
        "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
        "tests/test_package_source_profile_pending.py": "sha256:a534767cea2ab259657b15f7bf3d011ab02423f4fbb2433ffba4885af1207a7b",
    }),
    "vstd-test-runtime-execution-regressions": ("sha256:c0f9f1c89962f26b31930958c9ce4a4c6c260f9089835f84bb30b510fbb9f466", {
        "tests/test_delegated_worker_exchange.py": "sha256:46bb1ec39c21a067258e9e9dc89b9ae2a871d2fa377bdf1d18d0c355914d4cba",
        "tests/test_package_measurement_execution.py": "sha256:e696b11fe70fa4eaa3679e0eb5a61a47037b0011180f531488c645d09f9b9f8c",
        "tests/test_package_policy_execution.py": "sha256:383b1d3f8a3e4a36d45b37900c3b345a2ddf6f21dcdaffbb09e65b225f74098e",
    }),
}


_FIXTURE_RECOVERY_TEST_VERIFIER_SOURCES = {
    "vstd-test-current-object-regressions": ("sha256:a94c43920de2b660c668e05f2b188c9b2a6c91b263da39f98e531c336e7665dc", {
        "tests/test_agency_surface.py": "sha256:1a03d20e9e8f9dd093ae65e3415d29fea759886185ee192263029bcef13d9aea",
    }),
    "vstd-test-governance-authority-regressions": ("sha256:c721c2c412bc64728b0c4e01c790487aa5f38b01c392fc02c2236c72774cffc9", {
        "tests/test_package_policy_route_integration.py": "sha256:5405e7903a95e892475bddc6e5a41adf05e932e5e5ce13a2dc62c31957a2cf46",
    }),
    "vstd-test-namespace-admission-regressions": ("sha256:916d3294d7ae885e8e1700f1fa18ab4c1c6f8229b25b288f1d324ddac26f3610", {
        "tests/test_applicability_declaration_contract.py": "sha256:9270fec7391e404dda76ccb2534e1959731ff54969c5bd81bb758173ef88586f",
        "tests/test_manifest_gate.py": "sha256:f4fd26a22eba0074c19b1414d823827b0970ed8d6a143b6ef859d39e70f14376",
        "tests/test_package_contract_coverage.py": "sha256:cd0fdd37329f5a7724ed450021ae2ab980822aaefedcfb2abf94c5be021fcce9",
        "tests/test_package_contract_profiles.py": "sha256:c5261c8a2a53b318de30f8a12f1c3298721765b7ffdae9e9e96fba8fd3f24237",
        "tests/test_package_harness_applicability.py": "sha256:4c780146b047acd9c9a03cd50ac45383b9aee2ded52ef4e716a47eb92714d54b",
        "tests/test_package_kind_requirements.py": "sha256:747a1df8081318d4464e68b6004c7b0622192e61510846c245ed18fc472f3a21",
        "tests/test_package_original_kind_catalog_repository_assets.py": "sha256:5b4bb55a127a636cae826f9a8afe8a638840bd6e3f18483ba5ef71494b2608f7",
        "tests/test_package_original_kind_catalog_retained.py": "sha256:e3cd805709e2f92679a1174172c4681a5dc01db5d69e98d4344879d786e4e50f",
        "tests/test_package_original_kind_catalog_runtime.py": "sha256:8f09a2fe3c20de4761ed2a398bde08134d97a335ecb78170278dc937124314ed",
        "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
        "tests/test_package_semantic_ownership.py": "sha256:b79a7fba70db8c89cf73b0d66dc6d9bbde1e4e700487b5f8a31a94f2ac80eb18",
        "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
        "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
        "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
        "tests/test_packaging_current_owner_source_review.py": "sha256:b7d8562e376d0e84a2267012092ee8301ab8b119bc2e4b273e8e60185c9115c4",
    }),
    "vstd-test-runtime-execution-regressions": ("sha256:12e51349114fe9b051784bc5394ce73919030a5be317c1fd3d9a2bcee1c3fa47", {
        "tests/test_delegated_worker_exchange.py": "sha256:cac2a7669f53e504b5f45cf6ab2b6255c644797be273206a8014fa95132a9576",
        "tests/test_package_ledger_execution.py": "sha256:852b47e7b3f02df82f53f5c63385fb954b4d85ce3b7da3a44688bccc26e2c70b",
        "tests/test_package_measurement_execution.py": "sha256:8bd6b78a53eca3184d51c97cb95f3d5e8dec97138db75adea5b67f73ed07fed2",
        "tests/test_package_policy_execution.py": "sha256:a926941a792b5e0976839554a0b2a4df30e5061dbed42908ad0c27d8b8c5fbfc",
    }),
}


_PUBLISHED_MARKER_TEST_SOURCE_REVIEW = {
    "vstd-test-namespace-admission-regressions": ("sha256:0dfc3b77ee5522b2f774ded8246cecdc14feaf5f14bae8986fb8e6b671663445", {
        "tests/test_manifest_gate.py": "sha256:90afd9489d4ec39cdabfd2ebab29c45c213076726259a6b0f5254c460d8ea2d6",
        "tests/test_namespace_consequence_graph.py": "sha256:2742e6dbbfcb4a4f62e62b2507550a60a855ad261ff76f04daf5d392db8ff095",
        "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
        "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
        "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
        "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
    }),
}


_PUBLISHED_MARKER_TEST_FACET_BASES = {'vstd-test-namespace-admission-regressions': 'sha256:cea142c5ed019c739440160b644e45ee63d04b803e6fea124abd0c02f7d775ab'}


_PEER_RECOVERY_TEST_VERIFIER_SOURCES = {
    "vstd-test-namespace-admission-regressions": ("sha256:0dfc3b77ee5522b2f774ded8246cecdc14feaf5f14bae8986fb8e6b671663445", {
        "tests/test_manifest_gate.py": "sha256:90afd9489d4ec39cdabfd2ebab29c45c213076726259a6b0f5254c460d8ea2d6",
        "tests/test_namespace_consequence_graph.py": "sha256:2742e6dbbfcb4a4f62e62b2507550a60a855ad261ff76f04daf5d392db8ff095",
        "tests/test_package_contract_profiles.py": "sha256:413da6e19bc3fcd08b67492175ca82899105af9896278025e929ded99e56c702",
        "tests/test_package_harness_applicability.py": "sha256:1bb79051a30d8e2f635de9d981d7bd1255278550ccbd5f8ff7faca579853eb62",
        "tests/test_package_kind_requirements.py": "sha256:74318c1643829e3ffc23fdb73d6d9543ad8389a8ab14a9cb8b1ffee0ba672916",
        "tests/test_package_original_kind_catalog_repository_assets.py": "sha256:88e51448b75d03392d43c802fa0970c56b9b9a6ad2f5c42ab38dc780856153dc",
        "tests/test_package_original_kind_catalog_retained.py": "sha256:419d58b1540216b5be0612036b1e7408d7a97c0b02ecf7a5b5e5a2be29e03e2a",
        "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
        "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
        "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
        "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
    }),
    "vstd-test-runtime-execution-regressions": ("sha256:7ab7bfded86700aee0652b928bc723fe838f3bee4b405b52e2fb054b51990400", {
        "tests/test_package_ledger_execution.py": "sha256:82f48fcc1dfc5549b05a654357aa28aee95064043779763def0d61173b994f06",
        "tests/test_package_protocol_execution.py": "sha256:0ae4cbbd3ed7fe3d934f33c9ce8bc2783d44986b26f13f4bf57765452b6c01f4",
    }),
}


_PEER_RECOVERY_TEST_FACET_BASES = {
    "vstd-test-runtime-execution-regressions": "sha256:3968c3403375a0c12f3c3db9acd1030b00940766d80b688c0e52ff78bee38a7b",
}

_PARTITION_SUCCESSOR_TEST_VERIFIER_SOURCES = {
    "vstd-test-namespace-admission-regressions": (
        "sha256:044c7527697d5f48ef4aea066b550583b3e4efa95230c21d48e2e42a8c058584",
        {
            "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
            "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
            "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
            "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
            "tests/test_package_source_contracts.py": "sha256:bc16a48b21c05bb9467bc94bdb9f5f9556b4da44cdfcf98d64597eb8b3164b19",
        },
    ),
}

_PARTITION_SUCCESSOR_TEST_FACET_BASES = {
    "vstd-test-namespace-admission-regressions": "sha256:2ad79cda7b358a10f3030d5278db69cad14cbe871e91159c26f4bfd334158d20",
}

_WAVE1_TEST_VERIFIER_SOURCES = {
    "vstd-test-namespace-admission-regressions": (
        "sha256:5bd0d42daa6147d0dbb67d40884a4fd95625b80a82310ab69a29b768d5c5da5b",
        {
            "tests/test_manifest_gate.py": "sha256:44dacd1b8b00e9afdc8d24506169a2dff9f0a09a03ee89fedfd271cde289eb67",
            "tests/test_package_original_kind_catalog_retained.py": "sha256:e019e00dbd2cd8b1cbdc48025127de2b47d9d421381f600d234b2d8b997989bd",
            "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
            "tests/test_package_polish_asset_source_review.py": "sha256:842224a763db2efacf0e8684752fde31e83c75e6608718f7fb10e8e90b24e44a",
            "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
            "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
            "tests/test_package_semantic_review_package_object.py": "sha256:00e7aa54ecee42e9be3614ed1abda287b0c04c25a7a71f25561c5ae8c5c5f849",
            "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
            "tests/test_package_source_contracts.py": "sha256:edea553cdbc1cf22acfd0f6c0a85066f0fd9458977116eeef667215f1a3b27bb",
        },
    ),
}

_WAVE1_TEST_FACET_BASES = {
    "vstd-test-namespace-admission-regressions": "sha256:025093339d126b5224f3d8f4cc97ab4a06af8dad839fce43b748c63a221d8fbb",
}

_WAVE2A_TEST_VERIFIER_SOURCES = {
    "vstd-test-namespace-admission-regressions": (
        "sha256:ddf29c63fbdbf3585d9b2ae800c675f3578628e8b806b714e15a159550ff6df5",
        {
            "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
            "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
            "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
            "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
            "tests/test_package_source_contracts.py": "sha256:12654a8a8f43eb79e71020d6668cf02bd5fd579fb9ed7721c9b18f254e0b7f96",
        },
    ),
}

_WAVE2A_TEST_FACET_BASES = {
    "vstd-test-namespace-admission-regressions": "sha256:4aa350bdb4b3bd68f0f6e9a8d3216bea55cf69b8b8144cc1420698a1a7bb9074",
}

_WAVE3_TEST_VERIFIER_SOURCES = {
    "vstd-test-namespace-admission-regressions": (
        "sha256:f025ea72d444cd9ae55a52b88223c7c5aea29d818a1ff0ef71e2b96c73db106f",
        {
            "tests/test_package_original_kind_catalog_repository_assets.py": "sha256:58874889492d029a68c96398a4bb949e246405028ff97b5429416b0f9ea5a0bd",
            "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
            "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
            "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
            "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
        },
    ),
}

_WAVE3_TEST_FACET_BASES = {
    "vstd-test-namespace-admission-regressions": "sha256:eba78100cbcfbe40764efe6765349c451d5f622720e25eb23302b61c65bca506",
}

# The reviewed test changes exercise source coordinates, graph and transaction
# fixtures, and subprocess collection. Each predecessor and changed path is exact.
_DOT_TEST_VERIFIER_SOURCES = {'vstd-test-namespace-admission-regressions': ('sha256:57b281d12cc58005fb92a6f26725fc68c5299603cb8f4b4a38b94220a2ee5bd4',
                                               {'tests/test_package_manifest_execution.py': 'sha256:c56cfee34c1a67b33cbf442ad2f208669b74c6d04b51ba4223fa0ed1fc4b3abf',
                                                'tests/test_package_original_kind_catalog_retained.py': 'sha256:57cab1941a167edc0c09b05f0112b82bc4274940a358a0d8ed885c9aed03b7cb',
                                                                                  'tests/test_package_original_kind_catalog_scripts_examples.py': 'sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39',
                                                                                  'tests/test_package_semantic_ownership_scripts_examples.py': 'sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c',
                                                'tests/test_package_semantic_ownership_tests_fixtures.py': 'sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e',
                                                'tests/test_package_semantic_review_partitions.py': 'sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525'}),
 'vstd-test-polish-regressions': ('sha256:cc71bc40da2e46f7ec043e4334ba13e06068eb6bc5e188229a222ea17a984224',
                                  {'tests/test_build_self_polish_tier1_ledger.py': 'sha256:bf9afd821dc3f2e8155ad8f3813af43ac0d7c93569ab9502c538d63627e6482a',
                                   'tests/test_package_polish_cumulative_graph.py': 'sha256:fa7b88f2c1a7b0c71a51bafd6da3eb7c5284f22f4f23069a67a0cf6a4d5aea34'}),  # predecessor pin
 'vstd-test-release-publication-regressions': ('sha256:84278069c888698c6d6437f84a1e3ed6fce50580593d9ffa660ad0de54707e08',
                                               {'tests/test_collected_test_ids_public_safe.py': 'sha256:a914e9bfc16110845889077b9469639613ceddfa6f0a70bdc0d0c8dd210a53c1'})}
_DOT_TEST_FACET_BASES = {'vstd-test-namespace-admission-regressions': 'sha256:d0507d254558d2d267f30051c55636ab0ddaebbab8b86f12c4d1c39388f8474e',
 'vstd-test-polish-regressions': 'sha256:b6c726c710b050e42680b14d9030ccc1bc5486fa1ca2e69634aef5ab0fffcb15',
 'vstd-test-release-publication-regressions': 'sha256:c5b88288fb39c5db3f4f779ee11e0483ccf043a5899c43e1b893f4666cece0ad'}


_WAVE4_TEST_VERIFIER_SOURCES = {
    "vstd-test-namespace-admission-regressions": (
        "sha256:432549bb8a4cb40db149bdc0b771b17f230309a8aba3d533914384359172a137",
        {
            "tests/test_package_kind_requirements.py": "sha256:55ef6ad7809787ce7690d902efdd153284d114d8dca03dfebbc9f5545f450575",
            "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
            "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
            "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
            "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
        },
    ),
}

_WAVE4_TEST_FACET_BASES = {
    "vstd-test-namespace-admission-regressions": "sha256:8ee7462702d5bfcbf992526150e0d8c1465a21be5fd07f63da8950a68fb99e82",
}


# The installed 61-path runtime test review acquired three regression-only edits:
# host-selected exchange authority, ledger recovery replay, and isolated checker selection.
_TIMEOUT_TEST_VERIFIER_SOURCES = {
    "vstd-test-runtime-execution-regressions": (
        "sha256:5e3e88e52f7bd0a298a3cb9328733f061f9b465d9107a4efcaf9e47cdb8c4d11",
        {"tests/test_package_execution_owned_process_tree.py": "sha256:d5ee646c5451749329a7f65425160116bcb1bdc9e4eee1ec2db109b3bfb00ead"},
    ),
}

_WORKER_LEDGER_TEST_VERIFIER_SOURCES = {
    "vstd-test-runtime-execution-regressions": (
        "sha256:bb456e4b924a59bce8d50e4f0db273a0cc059fa4b8c4a5a4dc7931f3c742eadf",
        {
            "tests/test_delegated_worker_exchange.py": "sha256:e04f2352b39a1d99a3d47fb9809b80efb967585edbfa168a682b75d21bf4bfe5",
            "tests/test_package_emulator_control_execution.py": "sha256:0e43b43d67a48b2c8abb862491775b79cd59e309a7538fc9a5b189b50c60e814",
            "tests/test_package_ledger_execution.py": "sha256:1be48d7bb937d851208dd172ac014f4947b606456dedfac479cdc2e702688772",
        },
    ),
}

_WORKER_LEDGER_TEST_FACET_BASES = {
    "vstd-test-runtime-execution-regressions": "sha256:24004b0ecb1834d3ae3d559e4e19a5ddd05142beaadaf93e921dce33dd29b272",
}


# The documentary registration and graph reviews updated four evidence pins in
# the 97-file namespace-admission owner. Reuse only its exact four source identities.
_DOCUMENTARY_TEST_VERIFIER_SOURCES = {
    "vstd-test-namespace-admission-regressions": (
        "sha256:fb041481606fbaa098df137c28212eb8dd3b3c4f8dbbee52027f6333b796ed38",
        {
            "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:6401cf1faa40bf449f4abd70df8b9aa36c9e6197a36866001fd6f4ee4e588d39",
            "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:e801f2c550ad68ccde0df08a14c09dd7c6e55ed41cdd822cd8a43932b22ca56c",
            "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:201fb70365ddf53ab4e0bab4085f94860ffbaf3dcef5823b3a53537a210ecc3e",
            "tests/test_package_semantic_review_partitions.py": "sha256:4bc5d9d5e75006d3adb15a56c7b12eab5d3ec5897c528742352833f17ef4c525",
        },
    ),
}

_DOCUMENTARY_TEST_FACET_BASES = {
    "vstd-test-namespace-admission-regressions": "sha256:fbb9027f4e45c8aa5c288d28f129f5a4e74b77d6792bb846bde725f6bec98903",
}


_WORKFLOW_TEST_VERIFIER_SOURCES = {
    "vstd-test-namespace-admission-regressions": (
        "sha256:edce115f7a02ec5e5bf8aee28c00fc07befd02bc6f5a1b3e1dea6c8728e86938",
        {"tests/test_polish0_interface_adversary.py": "sha256:87829bb5c4e40fa32f0e33c08c67c5601405bdf095beed7c438ca0e89e79b833"},
    ),
}


_RECHECK_TEST_VERIFIER_SOURCES = {
    "vstd-test-polish-regressions": (
        "sha256:1c43aac3ea2cd0eb7caba47debd3571ac05608455c7fc9c8dbfe34a02a0c2907",
        {"tests/test_package_self_polish_recheck.py": "sha256:8cf8741f568e8caf8ae36eba463226eaf5360bf986ba170b770c08953a35a567"},
    ),
}


def _reviewed_test_verifier_sources(owner, prior):
    sources = _REVIEWED_PACKAGE_REPAIR_TEST_SOURCES.get((owner, prior))
    if sources is not None:
        return sources
    if owner == "vstd-test-namespace-admission-regressions" and prior == "sha256:20f587042d0db204bf5194aac0e8bd12a2653cdfe7f0a6e6230cb9ab037e4d85":
        return _JOURNAL_ATOMIC_TEST_SOURCES
    if owner == "vstd-test-namespace-admission-regressions" and prior == "sha256:91f26edf0bfabb1a00d56253c7d5f69f98d68ca35a7a2432a2dff13f4789f29b":
        return _ASSET_SCOPE_CENSUS_TEST_SOURCES
    if owner == "vstd-test-namespace-admission-regressions" and prior == "sha256:a39b282eec94bccd5bd080a257b0983859cf089b663a2c5d130d70348907a43c":
        return _POLICY_SCOPE_CENSUS_TEST_SOURCES
    if owner == "vstd-test-namespace-admission-regressions" and prior == "sha256:8c80030d48c3bfde048663c9a108ba6db9fd4422bb5bb4c29f5d017e8809f5cf":
        return _MEASUREMENT_CENSUS_TEST_SOURCES
    if owner == "vstd-test-runtime-execution-regressions" and prior == "sha256:30e04ea1c4be5819700272ec836b73d9cf7a30aaa9f8c88a4621ce8079e85b0d":
        return _CONTENT_COORDINATE_RUNTIME_TEST_SOURCES
    if owner == "vstd-test-runtime-execution-regressions" and prior == "sha256:14e782e8bae02990fb707e427621c9c592e460a9aba7e02000e7080722bc4b05":
        return {"tests/test_delegated_worker_exchange.py": "sha256:263b2c14a0759d87def6fd0b02ba5ac40aa2a31fe691cd0ddb38cc45c173ef87"}
    if owner == "vstd-test-runtime-execution-regressions" and prior == "sha256:ac7049f53a06d159723944840b775ba3161cbd8a14db0e5053b0939571d9fe14":
        return {"tests/test_delegated_worker_exchange.py": "sha256:4f93dc10c180f4978c6f081f05f1498db2067fe57531888891fcc817157e73b1", "tests/test_package_ledger_execution.py": "sha256:b09eb7f5f1c7fa298349e93be157b81be47db9c0c08f2847864b53a858195e4b"}
    for registered in (_WORKFLOW_TEST_VERIFIER_SOURCES, _RECHECK_TEST_VERIFIER_SOURCES, _DOCUMENTARY_TEST_VERIFIER_SOURCES, _TIMEOUT_TEST_VERIFIER_SOURCES, _DOT_TEST_VERIFIER_SOURCES, _WORKER_LEDGER_TEST_VERIFIER_SOURCES, _WAVE4_TEST_VERIFIER_SOURCES, _WAVE3_TEST_VERIFIER_SOURCES, _WAVE2A_TEST_VERIFIER_SOURCES, _WAVE1_TEST_VERIFIER_SOURCES, _PARTITION_SUCCESSOR_TEST_VERIFIER_SOURCES, _PEER_RECOVERY_TEST_VERIFIER_SOURCES, _PUBLISHED_MARKER_TEST_SOURCE_REVIEW,
                       _FIXTURE_RECOVERY_TEST_VERIFIER_SOURCES, _RETAINED_REQUEST_TEST_VERIFIER_SOURCES,
                       _TRANSACTION_TEST_VERIFIER_SOURCES,
                       _TEST_VERIFIER_REVIEWED_SUCCESSORS,
                       _TEST_VERIFIER_REOPENINGS):
        entry = registered.get(owner)
        if entry is not None and entry[0] == prior:
            return entry[1]
    return None


_TEST_FACET_REVIEWED_BASES = {'vstd-test-namespace-admission-regressions': 'sha256:c4967d44a22868fc18454ec380f863813257c3528835c646e426417c6749b8c4',
 'vstd-test-polish-regressions': 'sha256:cd2679e6ff83110bf25bbc12389f21148f7675def9686bd154659cb5e5734d1b'}


_CASE_MATERIALIZER_REOPENINGS = {
    "ACTUATOR": ("sha256:24b7fd1b7a87fe648c180b296d1f77b18ff4ce344aad7090cc70ff396d7d5f5f", "sha256:a871adecc983678558cae4fd5553b8885138f7f721f454bae45541dee7dea092"),
    "MEASUREMENT": ("sha256:310266d3f8b3d8c370265e33c5a4f47117aae89a42e352c8a90a6c16b188b6d8", "sha256:4e4103d8743e48b8df5fdd573eb88584ea2228a3fd3e50ada030e21657632f7d"),
    "POLICY": ("sha256:db1edebb1f02263bb573308d1cc56412f0840b80dca255d342a8208c53935541", "sha256:b3d26e39b141b219f483fbdd8f18025c7ed51f52946e35e01582a8854442735a"),
    "TRANSACTION": ("sha256:d69d0615e3e650775cfe250f4939c875dc552f0a3d437f6bc2c80c3a768125e0", "sha256:d65657bc1d26ae49d697c54491fb5985f7a39acdf2e03f48c2730601bc3511da"),
}

# The native reference runtime moved to the standalone CPython 3.12.10 build:
# build_self_polish_native_cases.py gained the declared REFERENCE_RUNTIME, a
# reviewed rebase rule and new reference pins.  Each materializer answer replays
# with the same status, reason and evidence paths on the new bytes.
_CASE_MATERIALIZER_REFERENCE_RUNTIME_SUCCESSORS = {
    "ACTUATOR": ("sha256:a871adecc983678558cae4fd5553b8885138f7f721f454bae45541dee7dea092", "sha256:ac4ef35e41783a351ac12f9e3318c324627355558ec020900bd4a021284d0ad0"),
    "MEASUREMENT": ("sha256:4e4103d8743e48b8df5fdd573eb88584ea2228a3fd3e50ada030e21657632f7d", "sha256:1d8d4c03d5ea4a8cd0b8427e7a0c0c6e887f4f5894d057da2415b260dd36dece"),
    "POLICY": ("sha256:b3d26e39b141b219f483fbdd8f18025c7ed51f52946e35e01582a8854442735a", "sha256:cb0e50acfc9f621f382d63b138e554464788e468f55a9d0562943e7cd1acb879"),
    "TRANSACTION": ("sha256:d65657bc1d26ae49d697c54491fb5985f7a39acdf2e03f48c2730601bc3511da", "sha256:96f0823d11df2bd398e2b8b4bb1b5797138f253c42841819f25e7968e0de3c4c"),
}

_CASE_CORPUS_REOPENINGS = {
    "MEASUREMENT": ("sha256:615afb66d77e594cf3c628aae354c0ac0183caeebcd94da4055fe22862e4bf96", "sha256:a317cf4397a8bdf0c7da72d71fef482c62eed7f42ac61840997f5843ab145fca"),
    "POLICY": ("sha256:176976146c36b1c1b4eca9cba18d25f5320c44366735e82ccc5f5ebbbbf9c04d", "sha256:e32cfc1bd0f7afc914517a44cac20047a4ed2c12dd6e17625fdff8b6204b5e0f"),
    "SENSOR": ("sha256:9a74c9464a4b36daa6a62bd15521f84509b21dba788fd21ba39873dc423f81e6", "sha256:287d6c80732fcf1cc6f34d7251d66a8253536e953da1a7ef3f7c6aa0d5586c03"),
    "TRANSACTION": ("sha256:f509f9844f12d1c63b3fc27e65319555f057a00ea19fff8dba55c2bd2a7d8d8f", "sha256:751c4fe59ecf37a9c89f6e95ca3ae184297fe10ddb16966ebf324307992c341c"),
}

# The Tier 3 case builder now emits the MODEL-3.2 specimen for the declared
# Linux reference backend.  The corpus roles' reasons and evidence path are
# unchanged; only the builder's bytes move.
_CASE_CORPUS_LINUX_BACKEND_SUCCESSORS = {
    "MEASUREMENT": ("sha256:a317cf4397a8bdf0c7da72d71fef482c62eed7f42ac61840997f5843ab145fca", "sha256:11d39965f0bcc1686c2d8cd6f52794badc17526cbb08b360762f9b1bf41153e2"),
    "POLICY": ("sha256:e32cfc1bd0f7afc914517a44cac20047a4ed2c12dd6e17625fdff8b6204b5e0f", "sha256:cfb7ea466a0a8a303cda791958b4b5d816c1ff1fc04d6212eb82287d4251ffca"),
    "SENSOR": ("sha256:287d6c80732fcf1cc6f34d7251d66a8253536e953da1a7ef3f7c6aa0d5586c03", "sha256:aff1fffadb7cf311792ae6aacc01332349fd6e6fd819ad008d4640f3567199b4"),
    "TRANSACTION": ("sha256:751c4fe59ecf37a9c89f6e95ca3ae184297fe10ddb16966ebf324307992c341c", "sha256:3715e1017ce3b794634d410800bd22c659d85564a13ef49ee4124164c0840480"),
}

_SELF_POLISH_ROLE_REOPENINGS = {
    ("vstd-self-polish-native-case-registry", "POLICY"): (
        "sha256:6c01bc134bf253d2f55844ac16640fe40bb30fc8fdb15571a8d6baf1aa4c6c36",
        "sha256:8f75a4f3974fd4c63e3a55aca3a4155d480d12f23f415f3ccc8fec6a23621d29",
    ),
    ("vstd-self-polish-tier-controller", "ACTUATOR"): (
        "sha256:92fa9053d75c8a28a82a1ef49006d8b202cd71bdf5101c864063b5d995f90e59",
        "sha256:f6278f9a07f806984b734437dc555828954e42ff36368ba1deb3d80fc477f9e4",
    ),
    ("vstd-self-polish-tier-controller", "CONTROLLER"): (
        "sha256:a30c0f472a77b3948a92eb5ad332f909eab4e2506a262b89beb0df303c7bb43a",
        "sha256:d725738b702c0647b7d75e7caebdf925c63e6a8d7ff6f7b1a50c10d291e4b492",
    ),
    ("vstd-self-polish-tier-controller", "MEASUREMENT"): (
        "sha256:c964c913ab49e3d700c50a0078c88981fb8212d9c02ee783bfb2ea5bffc3f60b",
        "sha256:d35b53ffbb139327b79829612939c60fb4f0adb735783b2ed768b9dcf19be6f6",
    ),
    ("vstd-self-polish-tier-controller", "POLICY"): (
        "sha256:9eb60eb0fdc186adc0d83d5a75a2c7abf8bf5a076432543e0426796e1b3dd82c",
        "sha256:49fd48dd881a9bab607741caebe334a9812a681398f063030dad65f96dfbc6d1",
    ),
    ("vstd-self-polish-tier-controller", "PROTOCOL"): (
        "sha256:17e14bcabba4e3636c9c2a0080006626fc420fa346f0a226562678e731db95e6",
        "sha256:d364857185baaf48aa62b2dc7906e1da92294ea8965b8c94ab490cd5e0a30f3a",
    ),
    ("vstd-self-polish-tier-controller", "SENSOR"): (
        "sha256:93b3bcc32fca4b2c35bbd0c78112ec85b2466d580793fb45ae07259b346cb53e",
        "sha256:2e1a171d19bd989787275d785f6e0fbabb6c0d9f9ff26ee7d1d4dcdbf2b3371a",
    ),
}


# These source inventories were reviewed together with the parser precedence,
# package admission, and kind requirement changes. Each digest binds the full
# ordered set of role evidence paths and their file digests.
_REVIEWED_CONTROLLER_SOURCE_TRANSITIONS = {
    "vstd-package-kind-requirements": (
        ("POLICY",),
        (("sha256:0ee077d17cac6a8a6c3cd08fb117f9c68557c7c01c70ac2a1c7b167b6dfedc07",
          "sha256:3fcfebeb6f836aa012ac94a16af5229818c8ae0ede1c1a6932c54eb9c6e8d40a"),
         ("sha256:b5250383a40faba3ca143a5e39ae94cfaa70433e969bfa5e9952f584fde20283",
          "sha256:3fcfebeb6f836aa012ac94a16af5229818c8ae0ede1c1a6932c54eb9c6e8d40a"),
         ("sha256:b5250383a40faba3ca143a5e39ae94cfaa70433e969bfa5e9952f584fde20283",
          "sha256:3fcfebeb6f836aa012ac94a16af5229818c8ae0ede1c1a6932c54eb9c6e8d40a"),
         ("sha256:5b3aaaf91c7ab5a9a63ed96ec1bd8da02efe04d4039b02f7986303c8d8e45637",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:4c355285c8c24d55c6da17be89bc1f5f158ddec6cb2cebbe5e5072f3f1d4cfb3",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:6630bab69b978260f1a94b8aa412c59233b5c260faa38a502381a6b9002569c0",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:75771f4d746205d1437fccd8e632d17a962417e1a95dbbf402bf6f1034da0eaf",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:ce0799c0ce95f08cd7329614e1a7f8969dd3d3cf9288e5744985cdd11e966d82",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:dc17cebbbdad8f3cc93332133f54f2a1ff2cb25fe407b8e98959c73f89bb0d73",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:1f73ad9689e6a1d75d4cc9ee3ab066c906fc096f8cae0f2d4ada9dde6f9a6780",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:01d7347b1e91318db8ab849a8c4abf93c873dab18d27cf398b24458db46a00a4",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:c75b1d1c581fafa52e64feb2b14a99606cdc7222a258e3077ab4df3a9cf883c7",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:847dab0831d5f59f5243ea6bf31b0b24f33caa4e0cd56a36db1ded00be449b8a",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:fda8a9c21c7835bc2b22340e307c77ee13807b66fc2c33db5754608019141ec2",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:e605cb93555e5c6ecd50b62b02d82ac85af6b910bb62ea6bacc1a1b7cb435a18",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:d6ce4b72b34d173e60e1779c32eec6e62819a422e04907aba49bb467091c9b3a",
          "sha256:b06166f0e3186ba7bbfad8bf2906bc50ec1e64dc8d6e70ad0c6e9e650cf4ae55"),
         ("sha256:7e7f0a9fb68c76552ad7a2b7818944408e4c2bb22bd6cb78949d35816c23ebd0",
          "sha256:47c4ba0d65b56c26ffd5db293e523070ac2dfbcfa54b7933084220a46c479c74"),
         ("sha256:08cc72f474863690e830e7f4f674c580621adab1ff560eb96a6a3c48f61c0f2a",
          "sha256:47c4ba0d65b56c26ffd5db293e523070ac2dfbcfa54b7933084220a46c479c74"),
         ("sha256:b3352b714bb1ee927bc5b27b29cfed4ecb43192295600d010f4984c1ad1785b5",
          "sha256:47c4ba0d65b56c26ffd5db293e523070ac2dfbcfa54b7933084220a46c479c74"),
         ("sha256:18a9b45fb5f7ac41b1bd171f6af8272176fc922ac43c21352ce641072e4a7135",
          "sha256:47c4ba0d65b56c26ffd5db293e523070ac2dfbcfa54b7933084220a46c479c74"),
         ("sha256:8fef2f9183a5c980b9e0bf41d929ebc06bce44b61597b3d80fb684f8f551eec5",
          "sha256:47c4ba0d65b56c26ffd5db293e523070ac2dfbcfa54b7933084220a46c479c74"),
         ("sha256:f7f301c7dafb129f86d025708e0c802717107817aca1e15d53aabcfc1f386add",
          "sha256:47c4ba0d65b56c26ffd5db293e523070ac2dfbcfa54b7933084220a46c479c74"),
         ("sha256:936baa9ee771005e36a77b272c34f568f188f75c1996f716a1166786183ccf71",
          "sha256:47c4ba0d65b56c26ffd5db293e523070ac2dfbcfa54b7933084220a46c479c74"),
         ("sha256:f75f89eeb1a2a950d474f90cd549f0be804399fce145b1b61668b7fc474d1d69",
          "sha256:24e2199732a54042cbb220aeea8f4fb8fa5166678a025ed330e9a6e04b7f93d2"),
         ("sha256:1e28d6b3daf992f98106698956b54ca9364fd85d92e94fc2bd31771003c44628",
          "sha256:d6956e40384c5d94dcea76376f66481e78a100654780b85550487b43d217fa70"),
         ("sha256:17757dd547b8de414dfd4d9c1bde569485b3adc834e48cb0e56bff5a7922620b",
          "sha256:a523bb9a03901201fcbf238bb6107f9accd7934ea9cfd2fbc9309065b93ef6d0"),
         ("sha256:17757dd547b8de414dfd4d9c1bde569485b3adc834e48cb0e56bff5a7922620b",
          "sha256:ffa3ef4e178702ac454cb78a8a3ad4133ee48ba12c55a924fcb14cbc1b082156"),
         ("sha256:17757dd547b8de414dfd4d9c1bde569485b3adc834e48cb0e56bff5a7922620b",
          "sha256:357baa3ed38788e9e9157bb2d93ef1b71e4be30e49d993071bb2f4b28292d670"),
         ("sha256:d90336d8ea13e476903a4fe45825d99320e35c0817c0e5a91597dbb6a44585d3",
          "sha256:787c14f95839188c6751936974e6a2d045e5cddee46aab2a693000cdbdf95875"),
         ("sha256:d90336d8ea13e476903a4fe45825d99320e35c0817c0e5a91597dbb6a44585d3",
          "sha256:8dea806d2e1e4897c220c89430b1757e2b519b437fdb58ac3fe3307263b12529"),
         ("sha256:d90336d8ea13e476903a4fe45825d99320e35c0817c0e5a91597dbb6a44585d3",
          "sha256:94edf275ade25ae75f00d62066ab8eed9f6d4dbab6a9ffe4da5b2f5da049a808"),
         ("sha256:d5d9948e648f09db1d650c039fdd8f918d4ab1c822576edc4d57ef1432861442",
          "sha256:e2c9142e517b4a3b2bd3b95bb6f5516fcbc3182b263600b3a2f1aad90a5ccb9d"),
         ("sha256:d5d9948e648f09db1d650c039fdd8f918d4ab1c822576edc4d57ef1432861442",
          "sha256:ea352b5242c9e4bb1ee840c6b01411ee54a853aca28ed35b6b49885d0e38c8dc"),
         ("sha256:ccda6d51c5e32d66f1880ef33debe8ea60b58cc312e57851aa3be35ed5137ca9",
          "sha256:ea352b5242c9e4bb1ee840c6b01411ee54a853aca28ed35b6b49885d0e38c8dc"),
         ("sha256:ae2e8c1b1e042200f922717eeea4840e8e6455585da837ca71d470393349047d",
          "sha256:42bddc9b0b1172de21d33739ab3527ac7ea2cd7d3543c39920092d1bcbd4da66"),
         ("sha256:93ef41dcebef4af39c53dc58e7ea580646a02f4e537f85f2b97e028ce8cbfca2",
          "sha256:103c7b3d74918b3401c24964aa334314c72a61b842d729cfb2b9c5e28ec470c6"),
         ("sha256:3f233de004707955ffbbfcacc9de45cad15e299139eee2480b9c5a8421ee7e69",
          "sha256:ecdbb7b73ca7a3d02496a01724f99a8580511d0a26cd1000df6fcf68095d6826"),
         ("sha256:ed1433c3b01e80dc30fe713f291b66fd73b88fc3aa37b3dd485fc8f4c012fe96",
          "sha256:90400cdd17c871b88675d4e6bf8cbcfaf377d95748ecb9ea68e6427a3a568feb"),
         ("sha256:99b01d86669e79a7e06c71bf9705286f9d791fe88d6ba2ca5d273013cb8ec28b",
          "sha256:e80bb42087945d190742c3951594bcb867697596bbcc39fe9af9c2855debdeeb"),
         ("sha256:070691e20b0012df452fb6fe0e8381b35acf98427a5e0cbf30ec4e7e985490da",
          "sha256:e80bb42087945d190742c3951594bcb867697596bbcc39fe9af9c2855debdeeb"),
         ("sha256:c9a86103ea9f75361b9d143f49691c807ee31a07e917163311b9979b3691a51b",
          "sha256:e80bb42087945d190742c3951594bcb867697596bbcc39fe9af9c2855debdeeb"),
         ("sha256:1c001771bf97010af92acb5dbbb1439c6bd092c6b033e1b188170553f42a33be",
          "sha256:e80bb42087945d190742c3951594bcb867697596bbcc39fe9af9c2855debdeeb"),
         ("sha256:1c001771bf97010af92acb5dbbb1439c6bd092c6b033e1b188170553f42a33be",
          "sha256:010efc486f9fa8759c53a7de82af7d2d410c5135cb7b9176177d759a62af47f0"),
         ("sha256:4c98535faa028aa4e692f2bd621bf8fae2c768b7a244a6fe70e47eb9a5daee03",
          "sha256:010efc486f9fa8759c53a7de82af7d2d410c5135cb7b9176177d759a62af47f0"),
         ("sha256:4c98535faa028aa4e692f2bd621bf8fae2c768b7a244a6fe70e47eb9a5daee03",
          "sha256:47c4ba0d65b56c26ffd5db293e523070ac2dfbcfa54b7933084220a46c479c74"),
         ("sha256:1b8de3b9c28e248ff3757b8be3c68cbdcccabd327fa530539f3ef119fa3b5c68",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
         ("sha256:43357858c111f7cbd000d6e0f0575977ed76d77c4be19211f562a659c024aad7",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
         ("sha256:1ab3ea55424e9476592b047754bd8e4f6c6fa0890291c5183c34c76f8ac5a3e2",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
         ("sha256:e5be95417eefeba7b508cb520c32c49c40bc7a6800acd9d1c0395d5fc4a296de",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
         ("sha256:21bdd3a8a7a72f4d9eb708372e41d6e0d48991d33462f051c91fbfaef1899d5f",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
          ("sha256:bf819d4f9869fd424aba51b2f07c6ff977c97d40652d82bc937995245c97e0de",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
          ("sha256:329affb8454064657ff16f8f7dd6603ae105ed76fae69f016e8adc6ab044d253",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
          ("sha256:bbc49d1eb79cef7c82c15606f74e5526fecc87ed6046e98b3631cd201bca99b5",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
          ("sha256:c82bd340ce7d057a671b289af8f009c6c5f0a52d5b2977551489ed4c5c3ae053",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
          ("sha256:e107300e266a3c67378c6f02c484da657145574f6d7186c15287e3454402fce5",
          "sha256:c88cef4d2cd8ddf464e1e975d020ed28bd6b2534c54fd45b6ec7556111b08082"),
          ("sha256:c85752926e3366fff3d9b277a0e7fde357e25f737035ccbfa4717325f0d07c26",
           "sha256:6b6b7a3fa3dc2f0c44b06325c9862ce56d700b17c277e72706cb5c143b70f299"),
          ("sha256:64930f52822b05dbb29d03cfb36df000fcebf6b3dc0aedeaebfc525ddfa07092",
           "sha256:6b6b7a3fa3dc2f0c44b06325c9862ce56d700b17c277e72706cb5c143b70f299"),
          ("sha256:98506b93efe87ad135c5d45146359af5550b5d07b6b6ede42db8ee18f6072449",
           "sha256:6b6b7a3fa3dc2f0c44b06325c9862ce56d700b17c277e72706cb5c143b70f299"),
          ("sha256:727c8135427ef8dce173722925f3f64f7802ca8132253d4d986e06adaa097a70",
           "sha256:6b6b7a3fa3dc2f0c44b06325c9862ce56d700b17c277e72706cb5c143b70f299"),
          ("sha256:ee4bf0bdf6f5f5f7b1bcd713f17e621c3317af76837921da2d1a01c7a4383d57",
           "sha256:6b6b7a3fa3dc2f0c44b06325c9862ce56d700b17c277e72706cb5c143b70f299")),
    ),
    "vstd-package-semantic-review-policy": (
        ("POLICY",),
        (("sha256:ff0d222feb64a3324aa5a97ec6ab13c0f624f7ea1ddfe3f23e069940dbf75e2a",
          "sha256:5aaa075b6099c12de3c2331231c20b6e99a55833bc0526159b370da773d83dd3"),
         ("sha256:ff0d222feb64a3324aa5a97ec6ab13c0f624f7ea1ddfe3f23e069940dbf75e2a",
          "sha256:a426d7bd0533ebca5173934bf4648343e1ddd9398f4612e5500b033bc1a6c82e"),
         ("sha256:ff0d222feb64a3324aa5a97ec6ab13c0f624f7ea1ddfe3f23e069940dbf75e2a",
          "sha256:90d119743eb95bf56c04a76a049a14e31623d1850aa63b7bb13734b47888ed5a"),
         ("sha256:f697f488b86fc2f680078d98cbdcfb350e85ebe63ea08158c51e20ab3ed7664b",
          "sha256:164344adb4d6d8ddbd114fdb840cd2bfbc41f87e6640d0778089454b127ea257"),
         ("sha256:a796c886614f5ca07cb4164032295f45cfd6d0bc842c2d50f1c35b5f29598ba1",
          "sha256:82a70792f132b646d5518a784f108fed460655e20aff9e865b18527d9616309c"),
         ("sha256:540fb7be53bb4255abcc290a705085955730504871ebc3c3de0e8e6b3c59a092",
          "sha256:1c269ed82361aa136802d35f428aa5050a3d8a9264e62f6b3c484b95c4663d4e"),
         ("sha256:3af15878a67ebbddcc90907b2f4379b6f07a9c6900fe2e219f2ba500cb996680",
          "sha256:16498159e1def579bcee030256d58e947e7d67497a0441d91c98b38845eb1dd1"),
         ("sha256:ad72b62f2f131763de9ee3ebdef50cb0bd5eae0fc7c94d308f40c1a9f683c11c",
          "sha256:c88e0742e7250c477e5c512cd73b65fbe4ceae297178bb2d1dc2f189956693c7"),
         ("sha256:3f2bfd4b20e00c5e1636794313fc50592535de2502ce3562112de2f56b985bbe",
          "sha256:d9800f4a893769330d73aff0ee48f75c4f56e21093f5e618e5251d61c159fe67"),
         ("sha256:f5aecf5361f51632d4a7ec0fe8d91455b73cf5827b0d3801d4b607f2111565b7",
          "sha256:9598ea424af2d2d8bd57c420a2ca5040c456fad2026657330d7b8ba52557c3a7"),
         ("sha256:e67e3ff01a65800b5fb88d38852e533f422167cc5a02c26cd4d02ab88285e5fa",
          "sha256:55f9558531dd029b06d139327df3235b04118e7ee38dde12bc7976dd34b773c8"),
         ("sha256:aedadabb82aef4cc5fdb0ff29b114ecc9188fda39caab8f55faf1386658b7355",
          "sha256:887008072cb52918b927d4c3415b150933fabc26382f5c0efc16159a437c0829"),
         ("sha256:2ba82a271d2b0a066be6691884643cf8cc5c87ce71c5c1a7c3d6442265f98394",
          "sha256:0b55293c604793a28655a97381b19d389b78976a4df83352ef5f8faf16f45c23"),
         ("sha256:c9ceef6310823186238dcb7f7fa5aaa6b69d5981de113c15ec0423bc5e273342",
          "sha256:29347423c6c961123fe538ae66b95c488faa4ca027532bb052ea099d3a2474ed"),
         ("sha256:c9ceef6310823186238dcb7f7fa5aaa6b69d5981de113c15ec0423bc5e273342",
          "sha256:7b4b11a3f1535a44fc32ad64520c5d4dc597df4529d79999cbab9bc127db8a26"),
         ("sha256:c9ceef6310823186238dcb7f7fa5aaa6b69d5981de113c15ec0423bc5e273342",
          "sha256:cc8b0d83cc273cd69a7acb548a2e938165f644744787ee0d6736d14a587b0c91"),
         ("sha256:c9ceef6310823186238dcb7f7fa5aaa6b69d5981de113c15ec0423bc5e273342",
          "sha256:c0240d2686213381ce51729f72b67c466c4c34fdedbf7238318f0b22e6976733"),
         ("sha256:c9ceef6310823186238dcb7f7fa5aaa6b69d5981de113c15ec0423bc5e273342",
          "sha256:9c9b0f57901bcefd6a0d8bf505692bb1055611913ed42154d266106fd5eb2b71"),
         ("sha256:a01978fc74b8692086cd0343dc4abcc8a4aa032e0080a0495accf6cad1b70a2a",
          "sha256:fafd122720b78c6e88640cba24e3a1f50e118cdad226867e31d545b74174d722"),
         ("sha256:b0380b68a963ccb534e428ddc2c43b19b3bd9ccefd9e06c52c233c014673af69",
          "sha256:6b1b0040a052b4574c6dea161374aab4673e9c6f0f96c6a0eccb52cef697ed23"),
         ("sha256:b0380b68a963ccb534e428ddc2c43b19b3bd9ccefd9e06c52c233c014673af69",
          "sha256:20d847b183c28ef975cc7652f27a8a1ebf31971b50064ba1b138e99942011805"),
         ("sha256:97bbc8d8d57bb15c807c3857820d6ce0d1e687d3209ff1104e0de893c01d4c1b",
          "sha256:f09b81f49ea1860b4396f5e229e1c85dcbf94be841096a3eba7c20a3fab68488"),
         ("sha256:97bbc8d8d57bb15c807c3857820d6ce0d1e687d3209ff1104e0de893c01d4c1b",
          "sha256:a4d068cf0f453f10c8e1b4592f956a4c5222d136d1fce175025ad48313d74b84"),
         ("sha256:97bbc8d8d57bb15c807c3857820d6ce0d1e687d3209ff1104e0de893c01d4c1b",
          "sha256:740ebb9869f16f8d28af1295d658d8ab571309bff1a978cdad71e75c312f28c2"),
         ("sha256:97bbc8d8d57bb15c807c3857820d6ce0d1e687d3209ff1104e0de893c01d4c1b",
          "sha256:5c366153bab07140ba56fcfbdca075c3de62618e3c1c32cce58c92adb236abc2"),
         ("sha256:97bbc8d8d57bb15c807c3857820d6ce0d1e687d3209ff1104e0de893c01d4c1b",
          "sha256:3ce3b03dc40ddb7a37d48a817ce0eef96fce1e74de4be769bf9ab9d560cdaea2"),
         ("sha256:a8f4d0a75f2265c3d8514135b22cf48e92c6aee06a28389de96cc58e751d8fb0",
          "sha256:8cde510147155784a2a17a1af32aeab6445faabcc184d9f8dcd472a5daa40b35"),
         ("sha256:673ce16c735d735db600769ec666467a2245e028efe265339fc887588fdb83a2",
          "sha256:f36c0314964194eb2317f3ffce41a03cdc7febbeb9e4f8b2b3451dafb443be2c"),
         ("sha256:3d0e5c67db200277bb5d95c2c04eef01c59efa4018b1895353e231adce107dd7",
          "sha256:95009f0894fe85cd1ceee3e47c93ae69cc55268d3211752c734929dc3a9a55f8"),
         ("sha256:1b947b9280d370f41d0b9a05733111e0dff5c02856c2754814b896b42e844047",
          "sha256:7ef2f7571484a45b4c9ba23f06993962a045d3fad7584f114749efd4d3d03b7a"),
         ("sha256:ab14a83a6fc8a8e77ca12a8e72cbbdc4648de4cefe1914a1ace961eb781d29e0",
          "sha256:bcd6784210b5b409f627b1a1fcd956d2e1940ef5f03495322f12b202a4f39f85"),
         ("sha256:b516618027c730625d4dc4d38a0f9aa533f01d7598bcd0f1e3ddc1f2fefc1057",
          "sha256:7fef07b1984274f0a7e10bee32f7c01b78cb736878ec2d42fbdad92be3bee0ee"),
         ("sha256:b516618027c730625d4dc4d38a0f9aa533f01d7598bcd0f1e3ddc1f2fefc1057",
          "sha256:b47a94a194db9e9dedd625284958503b54967974fd0fabe6d7a5efb554d3333c"),
         ("sha256:b516618027c730625d4dc4d38a0f9aa533f01d7598bcd0f1e3ddc1f2fefc1057",
          "sha256:0b1729f9c8d1a56ae14e3f257072f96c1c0b272737355ba7e3a7928c4a23ac20"),
         ("sha256:cb86d47c8c48cb1cb5e9abe04376fa34e55153c41cea7f83f14c64c0be318883",
          "sha256:43451aeacfa603074a0929891376b37cf11eb303f0046c1273c38b934a7cd73e"),
         ("sha256:cb86d47c8c48cb1cb5e9abe04376fa34e55153c41cea7f83f14c64c0be318883",
          "sha256:aaec9b75574d43bcb7db688f441b73824802d78ed3fa1cc258aa8a1ab64143dc"),
         ("sha256:c6f84d9348ef4c72400b02f22b1b0f263ceb6eab5bd85a8a86abf7325dac8064",
          "sha256:80e469c6be875a028cff46b8f2e73277c510ba552547ddc0d23e5b1f99dbdbc1"),
         ("sha256:722d4473bc5205c926c7779e2bd77032bb3b4c6cf89e18418fd021d60a595e06",
          "sha256:f389e85d0e891c97b05a07f7e0b7f4dbd4a08c9dcb239068d003d909e1511398"),
         ("sha256:03222c3141aeb4d287632da5c51d0a2a1bc80ee0494234e7a4659fc4a23c9593",
          "sha256:58ca7dc1c1b358f54e776bcdf130293d506934e01cb4d2612441b794082a4568"),
         ("sha256:03222c3141aeb4d287632da5c51d0a2a1bc80ee0494234e7a4659fc4a23c9593",
          "sha256:132ef167fa3bad98d050ee5e2ae62abd7f781c870f229f330e3152119aaeb888"),
         ("sha256:03222c3141aeb4d287632da5c51d0a2a1bc80ee0494234e7a4659fc4a23c9593",
          "sha256:fc22ca0e47e3f23ea864f99ff5b59704c019cf776e63255f7225ad95bddf0aae"),
         ("sha256:03222c3141aeb4d287632da5c51d0a2a1bc80ee0494234e7a4659fc4a23c9593",
          "sha256:57ed4e8272ea2ff77be4435a1fc96986cceb4a5b36ee9d2b45e6075ee580c48b"),
         ("sha256:c66e71734a854b58f849126f9f9f313c17c0e752163e96c35ffc4c902114217d",
          "sha256:8a8ebe38995593d175bbec4a258534fa5bd355df38414e8e7f8fdb1927eaa707"),
         ("sha256:c66e71734a854b58f849126f9f9f313c17c0e752163e96c35ffc4c902114217d",
          "sha256:14cb72ebf37176c6e760c04ee258e46875de7d455ce8941c999e5d58b7c3e7b2"),
         ("sha256:c66e71734a854b58f849126f9f9f313c17c0e752163e96c35ffc4c902114217d",
          "sha256:fa4945211f59bafd47d4116fd5a891f4015ca2d36cf9478dac0febd5e7b3eb25"),
         ("sha256:c66e71734a854b58f849126f9f9f313c17c0e752163e96c35ffc4c902114217d",
          "sha256:8990293df51ce207c44248126861d602219d28f2af3ccf73a31f00c07ede9a4f"),
         ("sha256:c66e71734a854b58f849126f9f9f313c17c0e752163e96c35ffc4c902114217d",
          "sha256:d4e742f2f8c02c98749894cf25e28a292d261f79c102e9f2a7824b1ed704c83d"),
         ("sha256:c66e71734a854b58f849126f9f9f313c17c0e752163e96c35ffc4c902114217d",
          "sha256:709691dc540412f379475f08f8836ea09b23a8bcd4917add30aa480cb20a8638"),
         ("sha256:c66e71734a854b58f849126f9f9f313c17c0e752163e96c35ffc4c902114217d",
          "sha256:f2a81ae334b12cfd23ea38a521a4d31263066dbe0892d59143c1b987fb85b7f9"),
         ("sha256:1c667961786edea64cd3a376aa945ed531cdf3db17c053f1fb870a4c9b8a53d4",
          "sha256:a2b350d36e44222f11c401aaf6ea74f2ea27b62c88e1e20cac29ff9a96ec99e7"),
         ("sha256:1c667961786edea64cd3a376aa945ed531cdf3db17c053f1fb870a4c9b8a53d4",
          "sha256:630f8706e84bd3bfc7c9d4b869487a95b24358c70ba9a04e4e22c72bcd70a7f6"),
         ("sha256:507b2d11e552157b0f71574c0aa2e466f948a9d56bb16346e8630a687334c23e",
          "sha256:66fbfe93dfc236122d1e994fb05ed6dbe6e8840ed878cdfd4091c3d9bf21baa1"),
         ("sha256:58956961e5cd1f828adf45a4cc3faa3f387647ff715fdeac2f4fd1786db9267f",
          "sha256:2f150e8f5eb34959bb2c0179cafb200342946b4ecd8c13cd29aac631695b14c6"),
         ("sha256:243786f2caa742000b6174bd121564be999b4a102d160addb1e9e952d06a3791",
          "sha256:de510b017bad649885cdc47b470d7138b290656b50252cbec377b01c19202d2f"),
         ("sha256:ae787de96bbc27568db18c3f3088fb230605546bcde019da2e3cce26e749c20c",
          "sha256:12e840dc7d5de9ed904b992b458cf896f3c9172016e6b05ef636a8240ac34766"),
         ("sha256:a5a0671148ff68bd519f63315f37aea4f00bbf58c94b8893b750ce660caa1898",
          "sha256:1b0b933d2bad5b7780829af683a87f6c7bb3642903c4425e910e1d9f0f89b3e9"),
         ("sha256:fda1098f554719b9e062078806c4a9b79954d6a77362cb963ff4e7d49d7df1f8",
          "sha256:6455eedec63b99f2b92ebcd741f97380e8bffe473253ddb5712f9ce082897a70"),
         ("sha256:2ef45fb17411a99574dace4ee0a64640db73c34c43347ac7d00ec218ef5b1d0a",
          "sha256:4be9c9b8a37194b089c467dbcfaf13f27d6f6cefe07fc1224e23863ae9819185"),
         ("sha256:2ef45fb17411a99574dace4ee0a64640db73c34c43347ac7d00ec218ef5b1d0a",
          "sha256:f7d6b1835e5b0b22c95199008299c2cfe4bba01e27abc5351dcf98e5e6808cf6"),
         ("sha256:2ef45fb17411a99574dace4ee0a64640db73c34c43347ac7d00ec218ef5b1d0a",
          "sha256:25cd11c120133d65b58b277f0259ab928b3d5a6a5e1e87c60f06e58851638aea"),
         ("sha256:0116a8b2e3222ef6506000c7cf80fe4764de28da3481337555486c9a794b5508",
          "sha256:ea54c513c41e8e7dc082dc2fc192f9d143c01a50c43d19a7523bed39d8477dcd"),
         ("sha256:0116a8b2e3222ef6506000c7cf80fe4764de28da3481337555486c9a794b5508",
          "sha256:dadb6e6b03e7262aa1d7fcdb627ff27ec456b2598f28c02b4d0cb78d8e573651"),
         ("sha256:0116a8b2e3222ef6506000c7cf80fe4764de28da3481337555486c9a794b5508",
          "sha256:9de0378349c02340e50c5befebce9486043195254c60e040fff8a97aea40ac8b"),
         ("sha256:0116a8b2e3222ef6506000c7cf80fe4764de28da3481337555486c9a794b5508",
          "sha256:bc91d4d8bfc92a13ed3c36818a141437683de1e9f37cf94162bee10880befca9"),
         ("sha256:0116a8b2e3222ef6506000c7cf80fe4764de28da3481337555486c9a794b5508",
          "sha256:afadff10950a92763804c18f6aa18f925c789436f18658e464ea15f3b9e8c1d7"),
         ("sha256:0116a8b2e3222ef6506000c7cf80fe4764de28da3481337555486c9a794b5508",
          "sha256:2688439d63ba7a93eca4f653e5e996152cecb6284c77f41c3919ba7614680a8d"),
         ("sha256:0116a8b2e3222ef6506000c7cf80fe4764de28da3481337555486c9a794b5508",
          "sha256:54604d20f5ea9aefe7da4eb37c4c93a2eb80ca9296f660762e66c3b29f5a9eef"),
         ("sha256:0116a8b2e3222ef6506000c7cf80fe4764de28da3481337555486c9a794b5508",
          "sha256:647dce5e37e8f92cc2008a0a2113569107f6cbdb739cf8f72e5fa214ffc24498"),
         ("sha256:a10c147940e07782321cef53f7527cf9cfefce92ee0709f4208401c621ed9085",
          "sha256:82af27f4e0238908f7d752c2887c7297a5591d0f1f0e6655d8c6d151a8c18528"),
         ("sha256:a10c147940e07782321cef53f7527cf9cfefce92ee0709f4208401c621ed9085",
          "sha256:5800ad2160f3463ba7e58c75561442646fc4911f30d1eabdeac3445ea419db55"),
         ("sha256:a10c147940e07782321cef53f7527cf9cfefce92ee0709f4208401c621ed9085",
          "sha256:2e7f5ce1cac56e84e98542c9b9a0031b0101557696031978b40b280ac26fb92f"),
         ("sha256:a10c147940e07782321cef53f7527cf9cfefce92ee0709f4208401c621ed9085",
          "sha256:7bf4f10ed37ecbf4e5a135560bb61e91c7e15bce46eb18d9df57564ac24c911a"),
         ("sha256:1d5d03e24c7071e0cd4489ed201f09b179871400d261f1a127364aad4f71a6bf",
          "sha256:e1ade02f56c5b8a3dfefa449778f71d7951cf65279fbf897a1d9a9b419a163d9"),
         ("sha256:1d5d03e24c7071e0cd4489ed201f09b179871400d261f1a127364aad4f71a6bf",
          "sha256:6c8845ee858d5c34f5447b07c184bc5d7f4e43a425e74fda6bf195bc9639bff9"),
         ("sha256:1d5d03e24c7071e0cd4489ed201f09b179871400d261f1a127364aad4f71a6bf",
          "sha256:9d1762b1861a49800b35c54f64cb65b27066244f10ceb324e791f4c685c1dad7"),
         ("sha256:364d4c4329b455768cbb2cb7ef59e0d8a2f817712e9c2e7848f0365f7a3f2f71",
          "sha256:d7e0cdb2f0de3c4de88f3523d13de259e7e129e7c02e07eafcde522cbdbc7856"),
         ("sha256:364d4c4329b455768cbb2cb7ef59e0d8a2f817712e9c2e7848f0365f7a3f2f71",
          "sha256:df6db389b94cf6ac8543de06bb8b02f80e56791d8007d93d82eeefb7e559ac5f"),
         ("sha256:364d4c4329b455768cbb2cb7ef59e0d8a2f817712e9c2e7848f0365f7a3f2f71",
          "sha256:e7b3680f489fcb0701cad10050188b720e320127d1837218294803c7e6cb7081"),
         ("sha256:ca9f949ac331742dc597c1ec280bfc5cbdd6c6ef87e30dbea7411b67dee12578",
          "sha256:d4d4727944718fb828714e10b61382cddd84432888f3b5623ea0e4a8fb4683f9"),
         ("sha256:ca9f949ac331742dc597c1ec280bfc5cbdd6c6ef87e30dbea7411b67dee12578",
          "sha256:8b690a1ab5408b06f47127122728d007d187198be5b8356a6deff965c4ae9d04"),
         ("sha256:ca9f949ac331742dc597c1ec280bfc5cbdd6c6ef87e30dbea7411b67dee12578",
          "sha256:15d526e6089b5723f8d207cc9c752af1669597d413a4ba091a2150499c3ff49f"),
         ("sha256:ca9f949ac331742dc597c1ec280bfc5cbdd6c6ef87e30dbea7411b67dee12578",
          "sha256:4bc2c8837ce98b9c7a7d40c3f08c171ec9034f9813d274a45b1014a6fdc3deb2"),
         ("sha256:059b7c32a1a641be835c9e5f61b95f2e21b40999696d24c06531b57955e900e9",
          "sha256:0c9001b8996adf279bbaa574f77f931c056fa943d7601009908a8b7cd3d6c44d"),
         ("sha256:ca9f949ac331742dc597c1ec280bfc5cbdd6c6ef87e30dbea7411b67dee12578",
          "sha256:0c9001b8996adf279bbaa574f77f931c056fa943d7601009908a8b7cd3d6c44d"),
         ("sha256:a562b76e9afddd9c67ee8b20505c1dc7a1a55200f4cd81df6b153794f87808b8",
          "sha256:0c9001b8996adf279bbaa574f77f931c056fa943d7601009908a8b7cd3d6c44d"),
          ("sha256:fe86114f564a2c6ae01428cb0eecad38ffc0b0662023bcc3f90737534f105c51",
          "sha256:0c1f49ca8e9d4880dc7794f6c9219579b7995ee3aabfcfd14bd1b9ba0a5702f0"),
          ("sha256:0227440e8873e628834d62cb6dbf6d5c6e6bd4f9636751b697cfd2aac02026b3",
          "sha256:d3d8de7862557b3861bac84d16b0bf6c1931422b41b4b965f48e7d2390790f3e"),
          ("sha256:2ee15306d122d905e5c4a0583e5ddec9d09f3001ad4db734cca44ba331261f12",
          "sha256:1e9fb4ae6e1375e704284f8a6b4bfda0506c98fdff5141df9938ae9e39dd47bb"),
          ("sha256:61b6c4d2c47630fa7fc9b5eecdbf33d69c2566a5700bd73b4ca9dc563b54f153",
          "sha256:1e9fb4ae6e1375e704284f8a6b4bfda0506c98fdff5141df9938ae9e39dd47bb"),
          ("sha256:257b3680d79d3fcd0f05e17142f079f87522f7f1af314b66a6aa70ada271027c",
          "sha256:cde9a07e30cc5f0b920b496a1a067bd0e0e778057d17be9e202d15ed44b6b42e"),
          ("sha256:e36833790d3216ff5a56a07a279d88fe8860ec9764309e9e72de761655d3d4c2",
           "sha256:da0fc39d607cdd7b825ed4593e11fb5d2a406f9a101ca46fe0cf6dcfbbb21ce0"),
          ("sha256:ebe6d750ad750fdc1dc36ae19391f1f9aa3413da2ec25d35679901c00a051e6d",
           "sha256:da0fc39d607cdd7b825ed4593e11fb5d2a406f9a101ca46fe0cf6dcfbbb21ce0")),
    ),
    "vstd-package-polish-controller": (
        ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
        (("sha256:38c3e69bd86ae8dd35905b661dd9927824c0faf3769287c255dc1cab626367c5",
          "sha256:ba194cfeec8b415631144a9531a9fc3c18adef1259e39259444005a96c20d56f"),
         ("sha256:ba194cfeec8b415631144a9531a9fc3c18adef1259e39259444005a96c20d56f",
          "sha256:ba194cfeec8b415631144a9531a9fc3c18adef1259e39259444005a96c20d56f"),
         ("sha256:ba194cfeec8b415631144a9531a9fc3c18adef1259e39259444005a96c20d56f",
          "sha256:1bb70944c6978740662019a55e4586cc5498298da0ce84f6f4488a89d7798a49"),
         ("sha256:1bb70944c6978740662019a55e4586cc5498298da0ce84f6f4488a89d7798a49",
          "sha256:1bb70944c6978740662019a55e4586cc5498298da0ce84f6f4488a89d7798a49"),
         ("sha256:1bb70944c6978740662019a55e4586cc5498298da0ce84f6f4488a89d7798a49",
          "sha256:101057dbca4b047a96cceb0fcea4e5568910eeac1e21b1c01a1c3bcf69aaafdf"),
         ("sha256:101057dbca4b047a96cceb0fcea4e5568910eeac1e21b1c01a1c3bcf69aaafdf",
          "sha256:101057dbca4b047a96cceb0fcea4e5568910eeac1e21b1c01a1c3bcf69aaafdf")),
    ),
}


def _controller_review_inventory(root, files, evidence):
    """Bind the source template and verify every substituted digest against its producer.

    The migration and the review catalogs cite each other. Their current references
    are checked before projecting the enrollment identity. Published evidence always
    carries the original raw source digests.
    """
    from verifier.runtime import package_kind_requirements as kinds
    from verifier.runtime import package_original_kind_catalog_scripts_examples as scripts
    from verifier.runtime import package_semantic_review_polish as polish

    runtime = "src/verifier/runtime/"
    migration = runtime + "package_manifest_migration.py"
    central = runtime + "package_original_kind_catalog.py"
    assets = runtime + "package_original_kind_catalog_repository_assets.py"
    projections = []
    for ref in evidence:
        path = ref["path"]
        if path not in (runtime + "package_kind_requirements.py",
                        runtime + "package_original_kind_catalog_scripts_examples.py", central, assets):
            projections.append(ref)
            continue
        raw = (root / path).read_bytes()
        if bytes_digest(raw) != ref["sha256"] or files.get(path) != ref["sha256"]:
            raise ValueError("PACKAGE_CONTROLLER_INVENTORY_SOURCE_DIFFERS:" + path)
        if path == central:
            seal = scripts.SCRIPT_EXAMPLE_PARTIAL_PROFILE.canonical_digest
            if raw.count(seal.encode("ascii")) < 1:
                raise ValueError("PACKAGE_CONTROLLER_INVENTORY_REFERENCE_DIFFERS:" + path)
            # Mask every enrolled seal literal, not only the current last entry,
            # and collapse the resulting duplicate lines, so append-only
            # enrollment does not shift the inventory identity.
            raw = re.sub(rb'        "sha256:[0-9a-f]{64}",\n',
                         b'        "<checked-source-digest>",\n', raw)
            raw = re.sub(rb'(        "<checked-source-digest>",\n)\1+', rb'\1', raw)
            projections.append({"path": path, "sha256": bytes_digest(raw)})
            continue
        elif path == assets:
            central_digest = polish._current_evidence(root, (central,), files, object_id="vstd-package-semantic-review-policy")[0]["sha256"]
            if raw.count(central_digest.encode("ascii")) < 1:
                raise ValueError("PACKAGE_CONTROLLER_INVENTORY_REFERENCE_DIFFERS:" + path)
            raw = re.sub(rb'        "sha256:[0-9a-f]{64}",\n',
                         b'        "<checked-source-digest>",\n', raw)
            raw = re.sub(rb'(        "<checked-source-digest>",\n)\1+', rb'\1', raw)
            raw = re.sub(rb'enrolled\.append\("sha256:[0-9a-f]{64}"\)',
                         b'enrolled.append("<checked-source-digest>")', raw)
            raw = re.sub(rb'( *enrolled\.append\("<checked-source-digest>"\)\n)\1+', rb'\1', raw)
            projections.append({"path": path, "sha256": bytes_digest(raw)})
            continue
        else:
            compiler = polish._current_evidence(root, (migration,), files, object_id="vstd-package-manifest-migration-controller")[0]["sha256"]
            if path.endswith("/package_kind_requirements.py"):
                polish._current_evidence(root, (assets, *kinds._UV_LOCK_DOCUMENTATION_PATHS), files, object_id="vstd-package-kind-requirements")
                if kinds._uv_lock_catalog_review((root / assets).read_bytes(), files) is None:
                    raise ValueError("PACKAGE_CONTROLLER_INVENTORY_UV_CATALOG_DIFFERS")
                slots = [
                    (compiler, b'    "src/verifier/runtime/package_manifest_migration.py": "', b'",\n'),
                    (kinds._UV_LOCK_CATALOG_BASE, b'_UV_LOCK_CATALOG_BASE = "', b'"\n'),
                ]
            else:
                slots = [(compiler, b'        "src/verifier/runtime/package_manifest_migration.py",\n        "', b'",\n')]
                # The refresh pin changes on every predecessor enrollment; mask
                # it like the compiler slot so enrollment cannot shift identity.
                raw = re.sub(
                    rb'(package_manifest_refresh\.py",\n\s*.)sha256:[0-9a-f]{64}(.)',
                    rb'\1<checked-source-digest>\2', raw)
        for digest, prefix, suffix in slots:
            literal = prefix + digest.encode("ascii") + suffix
            if raw.count(literal) != 1:
                raise ValueError("PACKAGE_CONTROLLER_INVENTORY_REFERENCE_DIFFERS:" + path)
            raw = raw.replace(literal, prefix + b"<checked-source-digest>" + suffix)
        projections.append({"path": path, "sha256": bytes_digest(raw)})
    return value_digest(projections)


_DISPATCH_REVIEW_TRANSITIONS = {
    ('vstd-package-graph-contract', 'POLICY'): (
        "sha256:0e9e2729e96a8f09f93b3150ccec3783aa8bce19d897bcd16ae4d962afbcce41",
        "sha256:d32b1b66843adc938f85b5d797a78f8882500c0f8f8add9d7cfe9c3c7f9104b8"),
    ('vstd-package-worker-exchange', 'ACTUATOR'): (
        "sha256:8cf75f630c6f0f525ef70d3151ea1296863be26dce62ddf82c18b7537c7df9df",
        "sha256:6264cec65c98f5fec8fa773398522f140761c9207f24d51c597aafa7332a5f9e"),
    ('vstd-package-worker-exchange', 'FINBOT'): (
        "sha256:148562219c2225ecfe825df2ee8d96aab1decf9344c738888d78f4de663e402d",
        "sha256:33306dddbae2db12e3f36381676131e2e982aa6c408ce91446999dcdeda690b6"),
    ('vstd-package-worker-exchange', 'MARKET'): (
        "sha256:d1b6464ebbdf38bd332174af6b2d6a0b06a7da466474b86dd78e8ddd7fdcfd89",
        "sha256:0c40cd51120de0d15f7c1315fe76d75e69553d003273f3cfc9f3b938f58f5ca5"),
    ('vstd-package-worker-exchange', 'ROBOT'): (
        "sha256:ecf6f3e9e177bd75707d9cb1f11e40bd895d85eff4970f7b451bad115d148316",
        "sha256:c3d7cb209bcc80bd2ea742f911b172a713a070f8d5b2356cddb198599249f818"),
    ('vstd-package-worker-exchange', 'TRANSACTION'): (
        "sha256:bded60225597255fffeaf201b69d9c77938da656e926bf8eb7822685bc32927c",
        "sha256:dfdbd0480f19702355920aa43973dec24ca89b3fe2f1c21d3f286a39abdf3e73"),
}


_RETAINED_REQUEST_DISPATCH_TRANSITIONS = {
    ('vstd-package-graph-contract', 'POLICY'): (
        "sha256:d32b1b66843adc938f85b5d797a78f8882500c0f8f8add9d7cfe9c3c7f9104b8",
        "sha256:98fa9c4f0ec04f26bcfab642880fbe22097778ebba0542770603ac390cec8649"),
    ('vstd-package-worker-exchange', 'ACTUATOR'): (
        "sha256:6264cec65c98f5fec8fa773398522f140761c9207f24d51c597aafa7332a5f9e",
        "sha256:828515006a4999a088b6a3b5ec6a032b7b52e04544a72a08e7b601ce7f676bbb"),
    ('vstd-package-worker-exchange', 'FINBOT'): (
        "sha256:33306dddbae2db12e3f36381676131e2e982aa6c408ce91446999dcdeda690b6",
        "sha256:4cc8aaa3f2f45ff79b57d801959231616484431c8cf7340e446a646661d3ce38"),
    ('vstd-package-worker-exchange', 'MARKET'): (
        "sha256:0c40cd51120de0d15f7c1315fe76d75e69553d003273f3cfc9f3b938f58f5ca5",
        "sha256:22718038722e89982d9aa3e231bfe2b6f70680efaf05cf6780a5b244c3a735fc"),
    ('vstd-package-worker-exchange', 'ROBOT'): (
        "sha256:c3d7cb209bcc80bd2ea742f911b172a713a070f8d5b2356cddb198599249f818",
        "sha256:fab209e5009625a8e2b584e2e0c4fe212db628f6a34b739a72e57fe26a04145c"),
    ('vstd-package-worker-exchange', 'TRANSACTION'): (
        "sha256:dfdbd0480f19702355920aa43973dec24ca89b3fe2f1c21d3f286a39abdf3e73",
        "sha256:8a4d979c084af627aa13ae6da7c3a14ca3c1d7b911b9a3549ef452c3941bed69"),
}


_HOST_PHASE_SOURCE_TRANSITIONS = {
    ("vstd-package-instance-evidence", "MEASUREMENT"): (
        "sha256:5b3ed44f3afeea2989fd7e0bc3326c2a6447f8dce2b7f9f9399a2e24974a103d",
        "sha256:1ca84feed909c13f1aaff4a6647f163e2a1df3652ff2b87d699babb272faf3b9"),
    ("vstd-package-instance-evidence", "POLICY"): (
        "sha256:69a13fafdbabb90d80701fc0480c14198cdac43753d76ef5b1b01f1aee3bfb3e",
        "sha256:6401695e4efd7a25429d120462b9a710aafa6667696879364f39707dca321a76"),
    ("vstd-package-instance-evidence", "SENSOR"): (
        "sha256:6fbe32c3c447ef629220eb22d9f94925e5312af3e9d28d30506a4f73472f807a",
        "sha256:050181d22270c3e89d461e55ad1f7a89eabe06a553aa877677b14a964215d9d6"),
}


_PROVENANCE_RULE_DISPATCH_TRANSITIONS = {
    ("vstd-dataset-provenance-policy", "POLICY"): (
        "sha256:391ef33ab55685e4bc02e0d14af124d047482d5bcf48dfb98ecdc5a792e2125a",
        "sha256:3f82b491ce517870610172b40e56434b5ed258adeca42e246f6243c19ba9b391"),
}


_COMMISSIONED_FIXTURE_SOURCES = {
    "src/verifier/profiles/packaging-current-owner-fixture-inputs-1.json":
        "sha256:12d228db873d9106729e24dd58530215bd4a9c07a75d3930417134eb86c9f929",
    "src/verifier/runtime/fixture_corpus_execution.py":
        "sha256:d46e7af119bf6ed185de9f34094eef5896bff34432279e9e856d71071c23c0a0",
    "src/verifier/runtime/fixture_recovery_host.py":
        "sha256:b4979c346a2e09b4b43b6fdc8a3936cf19958e975b3449c6bcad4a7b4c7a1ace",
    "src/verifier/runtime/fixture_recovery_inputs.py":
        "sha256:e87876b3cfe3d0c68f64cd5b67a87ea92f23dbb7f750bd0eca3dd51fdb123f4f",
    "src/verifier/runtime/fixture_recovery_journal.py":
        "sha256:f7e035a87dce3e57fea09e55831809e8c86e61665b32a68e5b992a4d96879df7",
}


_COMMISSIONED_PUBLISHED_ROLES = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:4cc8aaa3f2f45ff79b57d801959231616484431c8cf7340e446a646661d3ce38",
        "sha256:93d03ef820bad82933d6a2c6873b145eda96561c37d2ff16b206d7364fa9fcf5"),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:22718038722e89982d9aa3e231bfe2b6f70680efaf05cf6780a5b244c3a735fc",
        "sha256:f651cb3c3f5491bf30a6a5869686a9f63f8e7a5fc32bfa4385df9ef214cc700e"),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:fab209e5009625a8e2b584e2e0c4fe212db628f6a34b739a72e57fe26a04145c",
        "sha256:28472cbf69f58e32b0582f6e9a749844f32d6d0a9e8e70e54e78f8120777803b"),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:d75301675b1baa154fb645f805b7ab21982195920c8b5e05c5132475f7dd2147",
        "sha256:9c688982c49b5f054e32fcf6ff21a5b1e4175a555cd84d0bf920b52654a56892"),
}

_COMMISSIONED_DISPATCH_TRANSITIONS = {
    ("vstd-package-worker-exchange", "ACTUATOR"): (
        "sha256:828515006a4999a088b6a3b5ec6a032b7b52e04544a72a08e7b601ce7f676bbb",
        "sha256:e49ef440a627ae29c5a72794fc101269d1e03a1fc9d8cf4cf805245af4da858b"),
    ("vstd-package-worker-exchange", "TRANSACTION"): (
        "sha256:8a4d979c084af627aa13ae6da7c3a14ca3c1d7b911b9a3549ef452c3941bed69",
        "sha256:109987b165001e51c7a08048f9324ce4e11a16558e786db75fe7e8f8c3a39c28"),
    ("vstd-package-instance-evidence", "MEASUREMENT"): (
        "sha256:1ca84feed909c13f1aaff4a6647f163e2a1df3652ff2b87d699babb272faf3b9",
        "sha256:af08b1ad8e670695d9dd334e12f700abf408fc6d99a5800a98bf22469f293157"),
    ("vstd-package-instance-evidence", "POLICY"): (
        "sha256:6401695e4efd7a25429d120462b9a710aafa6667696879364f39707dca321a76",
        "sha256:b51219639e71369dc5cc86161bd49d1dbbaee46be9c046fe53132faecb2206ce"),
    ("vstd-package-instance-evidence", "SENSOR"): (
        "sha256:050181d22270c3e89d461e55ad1f7a89eabe06a553aa877677b14a964215d9d6",
        "sha256:1c53f3be6985f1ab8a688f89fd1d594c20dd26bdac0824bf2b7fd1c72b3f7651"),
}


_PROVENANCE_CALL_EVIDENCE_TRANSITIONS = {
    ("vstd-dataset-provenance-policy", "POLICY"): (
        "sha256:3f82b491ce517870610172b40e56434b5ed258adeca42e246f6243c19ba9b391",
        "sha256:883f348b6198d218b8334a6efe00e2983f0cd01c7e06c6edb5f6deac1b9e5e73"),
}


_FIXTURE_GRAPH_CONTRACT_DISPATCH_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:98fa9c4f0ec04f26bcfab642880fbe22097778ebba0542770603ac390cec8649",
        "sha256:009de19600f0287829a6ef0e942ec8a1d0dea2f550598fed8a86ea25091797aa"),
}

_FIXTURE_RECOVERY_FIELD_REVIEW = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:009de19600f0287829a6ef0e942ec8a1d0dea2f550598fed8a86ea25091797aa",
        "sha256:d243e9663aa438cde52e8614d4ff96cf495d7c0ed984405066dacb8bf8ab7627"),
}


_SIMULATION_MEASUREMENT_SOURCE_TRANSITIONS = {
    ("vstd-simulation", "TRANSACTION"): (
        "sha256:c54c45076d1b1fa56f31296b3621f3d68b45d25e0ea64498f50bbdea0b27dd51",
        "sha256:7e239e4fc05fc771ee5224cfb75f8d3cf16636367fc5e2a54a90167eca38ef92"),
    ("vstd-simulation", "MEASUREMENT"): (
        "sha256:d12b02ca1bbe09784982d69347be94751412f01b445a41cec118004bd19ab14b",
        "sha256:d135b631d180d2ae1b20d62ea6c18d71eac832ee45c479fa94166d13ff276ef3"),
    ("vstd-simulation", "SENSOR"): (
        "sha256:990c1358112bdc350ae8f04c442ec2d3f89f64896ed0b7a8f88c6f7d8517549a",
        "sha256:d33c7a30cad49e923dbc7ecfd4558f968e9ac2c0ccd82ee00b394343ac69e94b"),
    ("vstd-simulation", "PROTOCOL"): (
        "sha256:960542e80ec7827bfb2132dbb9716e5fc30a737d4e1073ca4cbc84ba23de4b2d",
        "sha256:05a7b21fd194595a278638cac17379808033c42190ac1ba0d34a8961cf48cc68"),
    ("vstd-simulation", "POLICY"): (
        "sha256:a2285d9be80f102487ff169adc7a7ae94a8d90ee69940b2e946c8163b25ccdf5",
        "sha256:538f7d677733cd449bf097c0b51229c2b0bb4242d8a67d42a121733010302efe"),
}

_NATIVE_GATE_FIXTURE_PHASE_TRANSITIONS = {
    ("vstd-native-gate-suite", "MEASUREMENT"): (
        "sha256:a267105440ac5639535edbcb5272da40b532402c607b416b168e5dcae4acd042",
        "sha256:3f4fd315e07514e4f605163243a3b828f22cfd4368ebed5ef2b3df8e3aa925b8",
    ),
    ("vstd-native-gate-suite", "POLICY"): (
        "sha256:bd1c16b025359ec420d334de3d782eb6ef22cfc30bcf7c0565d554888539c2e3",
        "sha256:0f23019f10e813c03729c3a0ed049bb1ce1f58f19838f3906b89458369ca3cb2",
    ),
    ("vstd-native-gate-suite", "PROTOCOL"): (
        "sha256:df85adef47beb50fb2fc352fa2fd18119e73e53223cf28b5fcf5e59473d9ac79",
        "sha256:e8be742ba17dc19b54dbd16e3a6d19d2a1c1d6bebd4f7c10159e52222a9a9d2d",
    ),
    ("vstd-native-gate-suite", "SENSOR"): (
        "sha256:2c66bab9fa027b6201623dbf52fb860a88f26e36f473bb7f6a84b791e367ddfa",
        "sha256:8db4472019571c01ca2a013c4f75fddcbffb220c9c1c80a37cc51a709957f08b",
    ),
    ("vstd-native-gate-suite", "TRANSACTION"): (
        "sha256:cf6fbbc3d0d1df30493c4d7f32d7e68668e57832ea7d0be2c6fcfda58e9b1228",
        "sha256:caa7ab5a2a0d1dbd0f2964ea9734f35fbeb2fbe3130364207a973eccc837a77a",
    ),
}


_PEER_RECOVERY_DISPATCH_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:009de19600f0287829a6ef0e942ec8a1d0dea2f550598fed8a86ea25091797aa",
        "sha256:b59bbabf3d99f71bbbd9d76917568ddc2052c30c5465669e2fb24cb6a737cef7"),
    ("vstd-package-worker-exchange", "ACTUATOR"): (
        "sha256:e49ef440a627ae29c5a72794fc101269d1e03a1fc9d8cf4cf805245af4da858b",
        "sha256:4d8e8463644bc7016812021a2d8c21771d4e18dc8393052f59d46292ff806cbb"),
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:93d03ef820bad82933d6a2c6873b145eda96561c37d2ff16b206d7364fa9fcf5",
        "sha256:629c18aaed1f7e8cf6def1a76c349f69a9c64ecf04e22cded1ff101dd97dfa50"),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:f651cb3c3f5491bf30a6a5869686a9f63f8e7a5fc32bfa4385df9ef214cc700e",
        "sha256:087b6efd1bb817833ed32143c78ad7d8518a0078b218aa29c51116cdc05d5c0a"),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:9c688982c49b5f054e32fcf6ff21a5b1e4175a555cd84d0bf920b52654a56892",
        "sha256:76df86aa86c87a86cd8089ebc9f2a41bd53a6bece2c3b76574a2f154eaec2754"),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:28472cbf69f58e32b0582f6e9a749844f32d6d0a9e8e70e54e78f8120777803b",
        "sha256:b9cc8d424ba9439ebda1c971686496ee24837f6c9cf7d886521eb623d587ff50"),
    ("vstd-package-worker-exchange", "TRANSACTION"): (
        "sha256:109987b165001e51c7a08048f9324ce4e11a16558e786db75fe7e8f8c3a39c28",
        "sha256:984897ae59b2e6935837239e6bbd6705cdfe4a50bd0aac9975cd00fd86efabe8"),
}

_WAVE1_DISPATCH_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:b59bbabf3d99f71bbbd9d76917568ddc2052c30c5465669e2fb24cb6a737cef7",
        "sha256:c8396f9f02108f2532f816371d3f11428d9eb7773432f56bfcbf787785430922",
    ),
}

_AUTHORITY_FIELD_COVERAGE_DISPATCH_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:c8396f9f02108f2532f816371d3f11428d9eb7773432f56bfcbf787785430922",
        "sha256:6b20f26fcb744f63010bdeea7351c184db3f1a73907657ae66982411ea05dd37",
    ),
}

_TEST_PARTITION_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:fa3815e9ca8b13ba2dedd256baf627a4a452f8abea8caebc664d8c2bf6ef0403",
        "sha256:214479bcec70f7247b3c0db0bc59c15d48d6387fd46d3191452d80e26965973a",
    ),
}


_ASSET_PARTITION_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:214479bcec70f7247b3c0db0bc59c15d48d6387fd46d3191452d80e26965973a",
        "sha256:360e0d995b4ed6be52c853ff526cd74e3b772db6a04b8573fc059f81654a1f84",
    ),
}


_DOCUMENTARY_FIELD_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:f1a3fe8ac4e5515ccf92c13a576f7354b1cc627551b9121481f5827a93bba74d",
        "sha256:fa3815e9ca8b13ba2dedd256baf627a4a452f8abea8caebc664d8c2bf6ef0403",
    ),
}


_GRAPH_CONTRACT_COVERAGE_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:b88b1433d83e05571f10ba19773353cd25c381732a2ca922265fdde872640b83",
        "sha256:f1a3fe8ac4e5515ccf92c13a576f7354b1cc627551b9121481f5827a93bba74d",
    ),
}


# The source review replays POLICY and keeps the exact line-verified role meanings
# against the same consequence, dominance and refutation producers.
_NAMESPACE_RULE_ENGINE_POLICY_TRANSITIONS = {('vstd-namespace-rule-engine', 'POLICY'): ('sha256:830a7ca2cadb138a31490081bd8410d4f50c3b1156c17016e12b70d4d13daced',
                                            'sha256:1b12afaf44c84d8c6ef743207419c1b1dad1f746bcd65ea5a47e181fdb54e0d2')}
_NAMESPACE_RULE_ENGINE_LINE_TRANSITIONS = {('vstd-namespace-rule-engine', 'GRAPH'): ('sha256:7bf33f85be614165fc766f40aa269c66367e304077c0bf57853fa62aef0ab4c2',
                                           'sha256:93552a1060374d2a1ec2cc130c83355a47692c9d29f30cb9e1168df53273453b'),
 ('vstd-namespace-rule-engine', 'RECEIPT'): ('sha256:5331db358b8e2424cfb59e0b711f5d2cda69d7cb7f58cf7afc034c05d35d98ac',
                                             'sha256:85421031c2e6e55a09a422a36abbfd729cd2e31c995654c16573d2acc82648d0')}
_NAMESPACE_RULE_ENGINE_SOURCE_PINS = {'src/verifier/runtime/namespace_classification.py': 'sha256:40767214326e0de15d8a875f4a31a6ab08bbe144718ff53411fd77976ff4ddf2',
 'src/verifier/runtime/namespace_consequences.mjs': 'sha256:b8242dbc9ca0d972693416d7346935508f02c73530a2f924902a78fc0063266d',
 'src/verifier/runtime/namespace_consequences.py': 'sha256:b12d7836fe4f69a9fad63539dc3696a0231a76f765b39dcea976c971f7ed0f84',
 'src/verifier/runtime/namespace_contracts.py': 'sha256:acd60dc68b87188790a50bd20ba548955dd581e87396c23d3c07c0f73f36470f',
 'src/verifier/runtime/namespace_dominance.py': 'sha256:7f2e41764716a46e7d83b356fc38fc67047cb451639e826f03cd7e13cc0077ee',
 'src/verifier/runtime/namespace_refutation.py': 'sha256:31e404c5e6f27bddcded32757f5eb26835e283ba507c73b2b94527fae7f85285'}

# Agent update (Claude, 2026-12-26), not yet read by Tyler.  The joined closed-effect audit
# adds code to namespace_classification.py only.  The rule engine's three reviewed roles
# all say APPLIES; RECEIPT and GRAPH cite lines in namespace_refutation.py,
# namespace_consequences.py and namespace_dominance.py, which did not change, and POLICY's
# reviewed statement (it validates classification decisions) still describes the file.
# Each answer is carried with only its evidence rebound to the current bytes.  Carrying an
# APPLIES answer keeps every obligation it already selects.
_JOINED_AUDIT_RULE_ENGINE_SOURCE_PINS = {
    "src/verifier/runtime/namespace_classification.py": "sha256:7c27fc127fe22a79e6995a9d0addea37e9fc2dc1c4a75a32c41655dfa176afe6",
    "src/verifier/runtime/namespace_consequences.mjs": "sha256:c31b93f5b32bbcb935649b29ef284b2e2a41290cc91f200f91ed9a432e7444e3",
    "src/verifier/runtime/namespace_consequences.py": "sha256:b7d6970ae65d17f4d693b295022383d934493da797c4da8166dd720fe5be3c72",
    "src/verifier/runtime/namespace_contracts.py": "sha256:acd60dc68b87188790a50bd20ba548955dd581e87396c23d3c07c0f73f36470f",
    "src/verifier/runtime/namespace_dominance.py": "sha256:7f2e41764716a46e7d83b356fc38fc67047cb451639e826f03cd7e13cc0077ee",
    "src/verifier/runtime/namespace_refutation.py": "sha256:31e404c5e6f27bddcded32757f5eb26835e283ba507c73b2b94527fae7f85285",
}
_JOINED_AUDIT_RULE_ENGINE_POLICY_TRANSITIONS = {("vstd-namespace-rule-engine", "POLICY"): (
    "sha256:ab590d4825ff78cb10506ed332fff95d9dcbb4f11b31ba8eb120215694052ecd",
    "sha256:d5d9cb7dce8b54c7cfd726be19d2e299d8d7c8439855b9bc4175158951f8c049",
)}
_JOINED_AUDIT_RULE_ENGINE_LINE_TRANSITIONS = {
    ("vstd-namespace-rule-engine", "RECEIPT"): (
        "sha256:998c49009234eed4a19b7564af1167d3d1f4acbf0cd8b249865c30b037c18b23",
        "sha256:fc8128d68d1a230c515675fbbea953020eb7af58bb251e96e601e7ef773525a6",
    ),
    ("vstd-namespace-rule-engine", "GRAPH"): (
        "sha256:fa8a5a6b00e16f5dc1e29ef7232be70168bc6777944681a63ad69d51b6c33ea2",
        "sha256:8f2195ed9e6356361a64d7e1b83d57f20231083ac8b1129d1f369a2e959e3c96",
    ),
}


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  The joined audit's soundness
# repair (reflective reads, __all__ exports) and its presets again add code to
# namespace_classification.py only.  The rule engine's three APPLIES answers are carried
# from the joined-audit generation with only their evidence rebound to the current bytes.
_PRESET_RULE_ENGINE_SOURCE_PINS = {
    **_JOINED_AUDIT_RULE_ENGINE_SOURCE_PINS,
    "src/verifier/runtime/namespace_classification.py": "sha256:acc1170a5c5c01b204d0a416cfcebd4645ba817cbf6ff738c864ba2265e8de10",
}
_PRESET_RULE_ENGINE_POLICY_TRANSITIONS = {("vstd-namespace-rule-engine", "POLICY"): (
    "sha256:d5d9cb7dce8b54c7cfd726be19d2e299d8d7c8439855b9bc4175158951f8c049",
    "sha256:557987efaac8092b1472bb62251e64c88330a38c4a1a17d08c6b6fef7fe7ad6d",
)}
_PRESET_RULE_ENGINE_LINE_TRANSITIONS = {
    ("vstd-namespace-rule-engine", "RECEIPT"): (
        "sha256:fc8128d68d1a230c515675fbbea953020eb7af58bb251e96e601e7ef773525a6",
        "sha256:03bbbc309bfefb8c42462cc284bcb6bedddde8cba7c6e365967ffbde57232587",
    ),
    ("vstd-namespace-rule-engine", "GRAPH"): (
        "sha256:8f2195ed9e6356361a64d7e1b83d57f20231083ac8b1129d1f369a2e959e3c96",
        "sha256:b780ea97ecab09f4efb3151fc743d95be58dfd9b5d6276f136be6477559ce9b4",
    ),
}

# Agent update (Claude, 2026-12-27), not yet read by Tyler.  The computed-name write bound,
# three readings (table views and one read-only call, an exact owned-class guard, locals
# bound only to lists) and per-scope syntax caches again add code to
# namespace_classification.py only.  The rule engine's three APPLIES answers are carried
# from the preset generation with only their evidence rebound to the current bytes.
_WRITE_BOUND_RULE_ENGINE_SOURCE_PINS = {
    **_PRESET_RULE_ENGINE_SOURCE_PINS,
    "src/verifier/runtime/namespace_classification.py": "sha256:39b2720978cce1d612ff8b19798a4b5277447d7010ec0fe4e06d8d849ddcf216",
}
_WRITE_BOUND_RULE_ENGINE_POLICY_TRANSITIONS = {("vstd-namespace-rule-engine", "POLICY"): (
    "sha256:557987efaac8092b1472bb62251e64c88330a38c4a1a17d08c6b6fef7fe7ad6d",
    "sha256:e7e4515ab48a5c51bdf3227f2da456d43215aba64bb66b6b2ef1bd58c68652b4",
)}
_WRITE_BOUND_RULE_ENGINE_LINE_TRANSITIONS = {
    ("vstd-namespace-rule-engine", "RECEIPT"): (
        "sha256:03bbbc309bfefb8c42462cc284bcb6bedddde8cba7c6e365967ffbde57232587",
        "sha256:04e083e808b4b644a69425dc1d8b259b4412ed9752ea3f0531c51a73d9fd845b",
    ),
    ("vstd-namespace-rule-engine", "GRAPH"): (
        "sha256:b780ea97ecab09f4efb3151fc743d95be58dfd9b5d6276f136be6477559ce9b4",
        "sha256:554e9c50ab51f9c26cd0b0f8f1cb977f83999d9388aaa43776fdd56803dd09c5",
    ),
}

# Agent update (Claude, 2026-12-27), not yet read by Tyler.  Saved results and reuse
# (speed only: same verdicts) again add code to namespace_classification.py.  The rule
# engine's three APPLIES answers are carried from the write-bound generation with only
# their evidence rebound to the current bytes.
_SPEED_RULE_ENGINE_SOURCE_PINS = {
    **_WRITE_BOUND_RULE_ENGINE_SOURCE_PINS,
    "src/verifier/runtime/namespace_classification.py": "sha256:27fb1fc81860e4b7cc350b7beeeada9c5b3fabf647fc77116eb168b7ce4f9393",
}
_SPEED_RULE_ENGINE_POLICY_TRANSITIONS = {("vstd-namespace-rule-engine", "POLICY"): (
    "sha256:e7e4515ab48a5c51bdf3227f2da456d43215aba64bb66b6b2ef1bd58c68652b4",
    "sha256:a09592b8202ae8eb1ddcb3c2943b2b3ca3ddf2fc55b48c5cfd9bb35cc14cd374",
)}
_SPEED_RULE_ENGINE_LINE_TRANSITIONS = {
    ("vstd-namespace-rule-engine", "RECEIPT"): (
        "sha256:04e083e808b4b644a69425dc1d8b259b4412ed9752ea3f0531c51a73d9fd845b",
        "sha256:9d299d09e0b73e913c284ff6e85af14265b9b097343b619fa009230faaa21c3b",
    ),
    ("vstd-namespace-rule-engine", "GRAPH"): (
        "sha256:554e9c50ab51f9c26cd0b0f8f1cb977f83999d9388aaa43776fdd56803dd09c5",
        "sha256:dc53332d8a54a456d4909593fa897271ca1c322fd3639449161ecb5390bacca0",
    ),
}

# Agent update (Claude, 2026-12-28), not yet read by Tyler.  Saving the census-wide view
# digests once per exact census (speed only: same verdicts) again adds code to
# namespace_classification.py.  The rule engine's three APPLIES answers are carried from
# the speed generation with only their evidence rebound to the current bytes.
_VIEW_RULE_ENGINE_SOURCE_PINS = {
    **_SPEED_RULE_ENGINE_SOURCE_PINS,
    "src/verifier/runtime/namespace_classification.py": "sha256:853bdf895461e98230c3638f7fc2d3f9331f8b9c07c9c0d32e01fbaba291ff88",
}
_VIEW_RULE_ENGINE_POLICY_TRANSITIONS = {("vstd-namespace-rule-engine", "POLICY"): (
    "sha256:a09592b8202ae8eb1ddcb3c2943b2b3ca3ddf2fc55b48c5cfd9bb35cc14cd374",
    "sha256:f37db97c89e262358eaa744fa62a44d2c5ae5b25c04ebcfd10fc9634a3003da3",
)}
_VIEW_RULE_ENGINE_LINE_TRANSITIONS = {
    ("vstd-namespace-rule-engine", "RECEIPT"): (
        "sha256:9d299d09e0b73e913c284ff6e85af14265b9b097343b619fa009230faaa21c3b",
        "sha256:6291d49ef07816503d73e42e8728f93836e5b0fb8fbc81fbb4094c9a83a875b1",
    ),
    ("vstd-namespace-rule-engine", "GRAPH"): (
        "sha256:dc53332d8a54a456d4909593fa897271ca1c322fd3639449161ecb5390bacca0",
        "sha256:af3e8434d569ea0aefbbd042144477fc400ec32e83d5c4253fc95e916dcfda40",
    ),
}

_GRAPH_CONTRACT_PROFILE_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:cc9ecc90ac670b9219c29ef78916054ff03cd3b944a884c9dfb5216bd6ae2c63",
        "sha256:b88b1433d83e05571f10ba19773353cd25c381732a2ca922265fdde872640b83",
    ),
}


_MANIFEST_PERMISSION_GRAPH_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:fe49f5b3c1d24fc9e9c3bff52d88244ddd1756e01274cda0d92172aff7a0950f",
        "sha256:aeb174f595b0f465d735ce86758168543ce6cbf1756d68e92ecabe2148ac2b6b",
    ),
}

_NEXT_TEN_FIXTURE_OBSERVER_GRAPH_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:6b13e51ca6040e9ac2f086479116d19877766fa43a40b153b42a2c819a11f042",
        "sha256:fb37496f739eae03ea4f331e4a1b2e0172d69979d30325eb4fd069f2344c45f0",
    ),
}


_R26_PAGES_MARKER_OBSERVER_GRAPH_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:1bed6421c3a36b54ce391dc9708251707bedebfbe17614985ec85882301f4189",
        "sha256:b39514c9c262ed603a73745493144803e700b009f26fe126df6c2706c0ffd68b",
    ),
}

_PAGES_ONLY_OBSERVER_GRAPH_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:b25046c139f1fe705ddf55e2205fb56f34b1e841e4fb160ef9c76bc0e992fd57",
        "sha256:1bed6421c3a36b54ce391dc9708251707bedebfbe17614985ec85882301f4189",
    ),
}


_PAGES_SCHEMA_OBSERVER_GRAPH_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:922b41bbded2a31ff1df497e8d6cbc7afdcc62701a327be32116c8aa09b34696",
        "sha256:b25046c139f1fe705ddf55e2205fb56f34b1e841e4fb160ef9c76bc0e992fd57",
    ),
}


_RETAINED_FACET_DIRECT_OBSERVER_GRAPH_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:fb37496f739eae03ea4f331e4a1b2e0172d69979d30325eb4fd069f2344c45f0",
        "sha256:922b41bbded2a31ff1df497e8d6cbc7afdcc62701a327be32116c8aa09b34696",
    ),
}


_FIXTURE_COHORT_OBSERVER_GRAPH_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:aeb174f595b0f465d735ce86758168543ce6cbf1756d68e92ecabe2148ac2b6b",
        "sha256:6b13e51ca6040e9ac2f086479116d19877766fa43a40b153b42a2c819a11f042",
    ),
}


_GRAPH_CONTRACT_OBSERVER_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:98417e5e9a9f75d85ee3698d30c45e5561afe8db5cd4389182c24991cd90ec75",
        "sha256:fe49f5b3c1d24fc9e9c3bff52d88244ddd1756e01274cda0d92172aff7a0950f",
    ),
}


_JOINED_GRAPH_CONTRACT_SOURCE_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:6b20f26fcb744f63010bdeea7351c184db3f1a73907657ae66982411ea05dd37",
        "sha256:cc9ecc90ac670b9219c29ef78916054ff03cd3b944a884c9dfb5216bd6ae2c63",
    ),
}

_PEER_RECOVERY_UPDATED_DECLARATIONS = {
    ("vstd-package-worker-exchange", "ACTUATOR-0.3-feedback-and-interlocks"):
        "sha256:9abe5cb2ae13edfdef004d20461c679d3fdde0620fe037763c863799281a0531",
    ("vstd-package-worker-exchange", "PROTOCOL-0.3-failures-and-progress"):
        "sha256:74030f88fc1a834ad7be812d9d4d7fbe748595f24302b62c5f9eaaa9e95c6ac1",
    ("vstd-package-worker-exchange", "TRANSACTION-0.3-retry-and-replay"):
        "sha256:5d6c0d283572c684507d1862994ca733037984e20918d310e1f1beb207adbda7",
}


_LEDGER_HISTORY_AUTHORITY_DISPATCH_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:6e08ca35b6fe4bd7e3beffcd4c3612d79e4dda44effdf4daba0829082cafa8f8",
        "sha256:513a21e31dd111d18ce10f4b1dfb00f1a45ce4e338aae8a16344f84fb3647106",
    ),
}


_AUTHORED_FAMILY_VISIBILITY_GRAPH_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:b4f7f7b7c7fc1bf2dfa9b1c440b40139f73874eac3e0d6350e2a56a7f47061f8",
        "sha256:98417e5e9a9f75d85ee3698d30c45e5561afe8db5cd4389182c24991cd90ec75",
    ),
}


_DOCUMENTARY_ABSENCE_ROUTE_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:ea689a578e578af9a50f44fb703b540f2bf437adb2fab1d3eb8a5ac1fe23d34c",
        "sha256:b4f7f7b7c7fc1bf2dfa9b1c440b40139f73874eac3e0d6350e2a56a7f47061f8",
    ),
}


_PROVENANCE_LOCAL_FIELDS_GRAPH_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:513a21e31dd111d18ce10f4b1dfb00f1a45ce4e338aae8a16344f84fb3647106",
        "sha256:ea689a578e578af9a50f44fb703b540f2bf437adb2fab1d3eb8a5ac1fe23d34c",
    ),
}


_LEDGER_RECOVERY_DISPATCH_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:7e5322d62cfb5c56317032848a78324fb95c8b80456ec12456607ef7b864a425",
        "sha256:6e08ca35b6fe4bd7e3beffcd4c3612d79e4dda44effdf4daba0829082cafa8f8",
    ),
}


_WORKER_LIVENESS_DISPATCH_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:360e0d995b4ed6be52c853ff526cd74e3b772db6a04b8573fc059f81654a1f84",
        "sha256:7e5322d62cfb5c56317032848a78324fb95c8b80456ec12456607ef7b864a425",
    ),
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:8fb284514ad4295e92ca2a6011aafbdba6bc19cde2fd5d8f619a767167719f98",
        "sha256:7f0b2f2792d5e771bd3e302cf4fb0e38de9726920df13cc2fbe4fb4b66c9e8b9",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:46c9f1f21d7e2a7ea42f64c8e73f078e72d7ee56b0988ee3cc630efc8f20ac6e",
        "sha256:1752a48084db439d59543fdc9a2539230cc88f95c7fc6b1b5c46e87a71d56fa4",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:d0e069603095a5ddfd62e5e49183317d0556e9e72bfe7e9b33678f7f807b0837",
        "sha256:88509c7fc04287665009a14fddbe2485fad4e86a952d1500989cd03fcee995fd",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:cd7ff0dbcf36e1fca7b598a66af0a792e68255b53fe298cf88b158dcdc44f5ba",
        "sha256:f49f118acac2b369c8b4c5c6788867a997302a7d06e7ef436da75905474e718b",
    ),
}


_WORKER_LIVENESS_FAMILY = "PROTOCOL-0.3-failures-and-progress"
_WORKER_PREVIOUS_LIVENESS_BINDING = "sha256:4887cfce34558da3cbcbb78ed1a0c677bd5febe0022dfc9a4423275532562f82"


_PRESENTATION_GATE_SOURCE_TRANSITIONS = {
    ('vstd-native-gate-suite', 'MEASUREMENT'): (
        'sha256:3f4fd315e07514e4f605163243a3b828f22cfd4368ebed5ef2b3df8e3aa925b8',
        'sha256:af581e4a87f78e818034b143f7f3c7889b4ae9911be309cfe613ad7d1de43bcd',
    ),
    ('vstd-native-gate-suite', 'POLICY'): (
        'sha256:0f23019f10e813c03729c3a0ed049bb1ce1f58f19838f3906b89458369ca3cb2',
        'sha256:347c25c67e058a607e0b75e418ee8dd0d8b4ed2e23e186170d49f0ecbb19d7d0',
    ),
    ('vstd-native-gate-suite', 'PROTOCOL'): (
        'sha256:e8be742ba17dc19b54dbd16e3a6d19d2a1c1d6bebd4f7c10159e52222a9a9d2d',
        'sha256:c5394b36f47b9db17da44def08c45f0e0de00b1f63ae3a7fb733109452a0560e',
    ),
    ('vstd-native-gate-suite', 'SENSOR'): (
        'sha256:8db4472019571c01ca2a013c4f75fddcbffb220c9c1c80a37cc51a709957f08b',
        'sha256:e894277ee552b5204037c06234a503efff018cb70feffbd1d0dfe0e36adbbe1e',
    ),
    ('vstd-native-gate-suite', 'TRANSACTION'): (
        'sha256:caa7ab5a2a0d1dbd0f2964ea9734f35fbeb2fbe3130364207a973eccc837a77a',
        'sha256:b11652dc293b9484511f7e2363e852a8870d7bb40152ed19802bcaf52656cf3f',
    ),
}


_HISTORY_SOURCE_REOPENINGS = {
    ('vstd-package-instance-evidence', 'MEASUREMENT'): (
        "sha256:af08b1ad8e670695d9dd334e12f700abf408fc6d99a5800a98bf22469f293157",
        "sha256:2f723e5a2a67d5791aaba90aab024696d4aad27e74bc006d5d16a6bddf6f2477",
    ),
    ('vstd-package-instance-evidence', 'POLICY'): (
        "sha256:b51219639e71369dc5cc86161bd49d1dbbaee46be9c046fe53132faecb2206ce",
        "sha256:193c486f10b17550becd303587029975f5bd24da4ce1640941b095dd964d2bb0",
    ),
    ('vstd-package-instance-evidence', 'SENSOR'): (
        "sha256:1c53f3be6985f1ab8a688f89fd1d594c20dd26bdac0824bf2b7fd1c72b3f7651",
        "sha256:0fbceb989d75d279579f87634552e3223c38713106117b7998456f62fdd4d49e",
    ),
    ('vstd-package-worker-exchange', 'ACTUATOR'): (
        "sha256:4d8e8463644bc7016812021a2d8c21771d4e18dc8393052f59d46292ff806cbb",
        "sha256:11b67adc857a5717886713102616ccc1af0d3be3fbbf1f00ea1b8916f7f173fa",
    ),
    ('vstd-package-worker-exchange', 'FINBOT'): (
        "sha256:629c18aaed1f7e8cf6def1a76c349f69a9c64ecf04e22cded1ff101dd97dfa50",
        "sha256:44762947dc6d47e14f26adc59bdbb4bacb91f5a5416cd055158237343a8ae057",
    ),
    ('vstd-package-worker-exchange', 'MARKET'): (
        "sha256:087b6efd1bb817833ed32143c78ad7d8518a0078b218aa29c51116cdc05d5c0a",
        "sha256:07db08dc6a49a23716fad4318fd9f407b294d0aeb9fe7ed067bd19aed0c729d9",
    ),
    ('vstd-package-worker-exchange', 'ROBOT'): (
        "sha256:b9cc8d424ba9439ebda1c971686496ee24837f6c9cf7d886521eb623d587ff50",
        "sha256:0408c7e4b3fbe14c71ba959eb2308402d6e10d9279b09775998447d0b7ca046c",
    ),
    ('vstd-package-worker-exchange', 'TRANSACTION'): (
        "sha256:984897ae59b2e6935837239e6bbd6705cdfe4a50bd0aac9975cd00fd86efabe8",
        "sha256:ef00f745ff5a223abe1a6bd1d5a7d3092cb6de15072b6d6d50967540131c3768",
    ),
}

_HISTORY_SOURCE_PUBLISHED = {
    ('vstd-invocation-ledger', 'LEDGER'): (
        "sha256:add01130d867a36310e836b92a9adf813568aebb02e20df0093d8dd2025a94a0",
        "sha256:f3bd7c8742a056789fca1ac6793692ab8825e8ffa727ca8c250528738bfddfb7",
    ),
    ('vstd-invocation-ledger', 'POLICY'): (
        "sha256:533b03d18d596192cb803c2734f7f4b59e738d3536cc426a4c2f2fdbf88d29b7",
        "sha256:38b6fe902908f4926242222fc5c15c1e615c156778a5a885fe79c7f4ac207699",
    ),
    ('vstd-invocation-ledger', 'PROTOCOL'): (
        "sha256:b8d42686278d007f594ac9dc0bf81a60d458bb3a95696b0cdf39c89d37a9ff16",
        "sha256:c08632980388f1e2a48521f9c46f510f0b3cf918f80f0a80af3ce120b527d427",
    ),
    ('vstd-invocation-ledger', 'TRANSACTION'): (
        "sha256:e572833a3134a92d21e6b10ce035285795191ac90f854fc9491436aa42aa9507",
        "sha256:ee17c1e3a38d7288f0c933dd66d651b3c55bf7def7f5423b8bbe69d03d373583",
    ),
    ('vstd-package-worker-exchange', 'PROTOCOL'): (
        "sha256:76df86aa86c87a86cd8089ebc9f2a41bd53a6bece2c3b76574a2f154eaec2754",
        "sha256:84cbc0e4738f4fdf58c295a09ed4655f5e47fd5fd66284a6fec0637e655bc15b",
    ),
}


_WINDOWS_FIXTURE_SOURCE_ROLE_TRANSITIONS = {
    ('vstd-package-worker-exchange', 'FINBOT'): (
        "sha256:44762947dc6d47e14f26adc59bdbb4bacb91f5a5416cd055158237343a8ae057",
        "sha256:8fb284514ad4295e92ca2a6011aafbdba6bc19cde2fd5d8f619a767167719f98",
    ),
    ('vstd-package-worker-exchange', 'MARKET'): (
        "sha256:07db08dc6a49a23716fad4318fd9f407b294d0aeb9fe7ed067bd19aed0c729d9",
        "sha256:46c9f1f21d7e2a7ea42f64c8e73f078e72d7ee56b0988ee3cc630efc8f20ac6e",
    ),
    ('vstd-package-worker-exchange', 'ROBOT'): (
        "sha256:0408c7e4b3fbe14c71ba959eb2308402d6e10d9279b09775998447d0b7ca046c",
        "sha256:cd7ff0dbcf36e1fca7b598a66af0a792e68255b53fe298cf88b158dcdc44f5ba",
    ),
    ('vstd-repository-admission-reconciler', 'MEASUREMENT'): (
        "sha256:cba617e85684ff33773a41400c53ec76c698637ff46d2fa2aba189f889a3b53c",
        "sha256:705074724d8bfe52f54d374689c1e47c1de73eb55b6ddfcb24de7f178acc91bc",
    ),
    ('vstd-repository-admission-reconciler', 'POLICY'): (
        "sha256:eb91169261d136d665d5dad6e90b830568694134e30a512bfef0b8f738a26aa7",
        "sha256:303fef3d5dfd5885279db2cf4c2787703444c1392bca806ad8f84e9242cd98f3",
    ),
    ('vstd-repository-admission-reconciler', 'PROTOCOL'): (
        "sha256:de07946233b229ac953e9f0f0549ca0b1207522ccdfa93542f6ff45d4af00a17",
        "sha256:53a4c94313c4d162df1cf57667637e24879976ecb71ad6ee12c1d55f7d42afbf",
    ),
    ('vstd-repository-admission-reconciler', 'SENSOR'): (
        "sha256:0fdd3cfccbe40628019628da4319d8436f1617f088e2531e18ea5ed1ccc62c20",
        "sha256:4f890cc78aecbf63d8b52658968979de8123779f3abef5bae3fd593039175b24",
    ),
}


_POLICY_ENFORCEMENT_DISPATCH_TRANSITIONS = {
    ("vstd-policy-enforcement-engine", "POLICY"): (
        "sha256:fff1b313143a13db8c1aa0e7f8136a610f7ae4129147617e135476d36a0e86c6",
        "sha256:b5bd2a2b1bc5282b093dd08b45d81fd88365beebd763f34004c8931dae8d0d38",
    ),
}


# The reviewed engine successor changes only the three source-route pin literals.
# Its receipt producer and separate oracle retain their prior source meaning.
_POLICY_ENGINE_ROLE_TRANSITIONS = {
    ("vstd-policy-enforcement-engine", "RECEIPT"): (
        "sha256:68fb9003bb28cff75036684a31ff83644f759136b461dd80f767a131f248481c",
        "sha256:dbcbdd66b35890398b1b732c8e773ebc27b34c0e03144fa8dc5e983dd3caff12",
    ),
    ("vstd-policy-enforcement-engine", "VERIFIER"): (
        "sha256:2a44ba70a7944681f55075685d0e7f936566bd7a84f6bc961f843626a8865046",
        "sha256:8332c9bc3d6dc52c694d5026854873abbd92e80bf11950748aeed3799284e3f4",
    ),
}


_FIXTURE_RECOVERY_LEDGER_ROLE_TRANSITIONS = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:7f0b2f2792d5e771bd3e302cf4fb0e38de9726920df13cc2fbe4fb4b66c9e8b9",
        "sha256:00b350b759bf30ca7f9613ff8d7e7736b4cd03fc2053d69f3cfe74c3b984c55c",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:1752a48084db439d59543fdc9a2539230cc88f95c7fc6b1b5c46e87a71d56fa4",
        "sha256:e411b578071aef61383a6357b3887ec8110190e5f78a23fd5166f863057fd620",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:88509c7fc04287665009a14fddbe2485fad4e86a952d1500989cd03fcee995fd",
        "sha256:3ad414b4622a1e7bed6c20c2bbf381782418cdac7581ac251956de6e49ad10ee",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:f49f118acac2b369c8b4c5c6788867a997302a7d06e7ef436da75905474e718b",
        "sha256:a807a5c0bd23f48bb6fb625317462464ad3bfefefc359fa2145076f8af005b01",
    ),
}


# Exact documentary reason projection leaves the dispatch and three PROTOCOL
# field declarations unchanged. Replay every reviewed source before carrying them.
_FIXTURE_DOCUMENTARY_PILOT_ROLE_TRANSITIONS = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:00b350b759bf30ca7f9613ff8d7e7736b4cd03fc2053d69f3cfe74c3b984c55c",
        "sha256:1f4c15a9dbf69429a194c70ec93085d80bcd3e0d44e06e6f707cc7c9095b3402",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:e411b578071aef61383a6357b3887ec8110190e5f78a23fd5166f863057fd620",
        "sha256:029717ec5960d9ee6ac2ca5effb1fb28c6e9a2b59d118f23a29a2f1502350a20",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:3ad414b4622a1e7bed6c20c2bbf381782418cdac7581ac251956de6e49ad10ee",
        "sha256:a70f7d13e12f9f6efb578c84aa82a87e6b3acc96b414fb9d1b8191f8e9977c72",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:a807a5c0bd23f48bb6fb625317462464ad3bfefefc359fa2145076f8af005b01",
        "sha256:7ac26e6fa0d9b619e2670bb487eb17e0408df7ebdfd55c0c1dd4dd142121fb36",
    ),
}


_FIXTURE_DOCUMENTARY_COHORT_ROLE_TRANSITIONS = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:1f4c15a9dbf69429a194c70ec93085d80bcd3e0d44e06e6f707cc7c9095b3402",
        "sha256:5f41053c81338f81f135874618e802aafeadb558d1d67812ea471b52605f5069",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:029717ec5960d9ee6ac2ca5effb1fb28c6e9a2b59d118f23a29a2f1502350a20",
        "sha256:9d8fa96c116ed0f5a41e1e98a6062567d3c8301c1a1e963081fbda5a0c0aacf6",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:a70f7d13e12f9f6efb578c84aa82a87e6b3acc96b414fb9d1b8191f8e9977c72",
        "sha256:3bd9777add43523cb1be9392f88a05b5d5a8078de7bed5f6edf27847cb3280b0",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:7ac26e6fa0d9b619e2670bb487eb17e0408df7ebdfd55c0c1dd4dd142121fb36",
        "sha256:0c9897e0d557e89abc4ad5520a44a8847878e85426f0f1351145334c4a742152",
    ),
}


_R26_PAGES_MARKER_WORKER_ROLE_TRANSITIONS = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:0be15dbae40e06c29c1eb588da1d27eecead78d37a2b3650e95b062cc0ec4a93",
        "sha256:2a5105bc6b7d5801bedfdf8e63b85319503c807b5c7742a96a3ac0d92135c5c5",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:8c4b692fed1b8c224f99457baff92ec4adfe77330c82d3225ee35501e64438e1",
        "sha256:042ab379184496e0d75015ab5450a3ca2157ee02d5d3d9c4b57bc0dbe51ba0c8",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:6053eca380da67ca7c68fbf41ca4173cb5545e43ac96e9b01486a244ab115e1e",
        "sha256:9dd168e95c9e888c411844bf58fa815fd79bdf0aabdf5e5a4eff038970745f3a",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:03f0d80a1906899bb124ac91da08da476d8d827210f9ff26cb223fd3cbc9b891",
        "sha256:85a1ec57198399d2fc66b31996e59557d89c1a966d19076d7567421dca7dc2c8",
    ),
}

_FIXTURE_PAGES_ONLY_ROLE_TRANSITIONS = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:d48455c0eeebbd2e09e445abe87858e26ff9ead9dea3c9e1e863b7bb1a0f4a86",
        "sha256:0be15dbae40e06c29c1eb588da1d27eecead78d37a2b3650e95b062cc0ec4a93",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:38fb3bb8d0e01854389dd9bfc1d9523f507607f8e4efed273ed158617f692ef7",
        "sha256:8c4b692fed1b8c224f99457baff92ec4adfe77330c82d3225ee35501e64438e1",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:89e27927a3da3206d3010213929d27305b0918c146107337a2110b80fd28f88f",
        "sha256:6053eca380da67ca7c68fbf41ca4173cb5545e43ac96e9b01486a244ab115e1e",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:497a8710b97e2052af52fbd2439a4989184a3d6989260a9cffcef7758bac3f69",
        "sha256:03f0d80a1906899bb124ac91da08da476d8d827210f9ff26cb223fd3cbc9b891",
    ),
}

_FIXTURE_PAGES_SCHEMA_ROLE_TRANSITIONS = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:277ac9b9caa222ed95946651e1179a76e8f00c2260d27658f56a02baf73f3795",
        "sha256:d48455c0eeebbd2e09e445abe87858e26ff9ead9dea3c9e1e863b7bb1a0f4a86",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:218ba96d641561f9d31702c8dabfa58734add5fe13375d161a6766dd7a303fdf",
        "sha256:38fb3bb8d0e01854389dd9bfc1d9523f507607f8e4efed273ed158617f692ef7",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:b1b84fa3fac4f70e0acaf989193922bee1561d53228bd46a3141bff7dd320370",
        "sha256:89e27927a3da3206d3010213929d27305b0918c146107337a2110b80fd28f88f",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:cc49b704f447158e5a5aa9b02afe9f54c55634398a748507b65e538a09049d77",
        "sha256:497a8710b97e2052af52fbd2439a4989184a3d6989260a9cffcef7758bac3f69",
    ),
}

_FIXTURE_RETAINED_FACET_DOCUMENTARY_ROLE_TRANSITIONS = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:28bdcc044c55c5cd5d969d06a3667890e254ecbd748f3f1b3919d5cf7fb7a892",
        "sha256:277ac9b9caa222ed95946651e1179a76e8f00c2260d27658f56a02baf73f3795",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:403e937cb217614ddabcf6e908a58c32e7f823e806d25199ff11a5c3f4f68b8e",
        "sha256:218ba96d641561f9d31702c8dabfa58734add5fe13375d161a6766dd7a303fdf",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:ba4ec1674f3ca9e4d958d36ad5ae661f31750306c2392c331b9c26043a26f4bc",
        "sha256:b1b84fa3fac4f70e0acaf989193922bee1561d53228bd46a3141bff7dd320370",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:15ca30450f216fd77198db6c4470f02f439f8d3f6bbdbf2325ca87d04456d097",
        "sha256:cc49b704f447158e5a5aa9b02afe9f54c55634398a748507b65e538a09049d77",
    ),
}

_FIXTURE_NO_LINK_DOCUMENTARY_ROLE_TRANSITIONS = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:5f41053c81338f81f135874618e802aafeadb558d1d67812ea471b52605f5069",
        "sha256:28bdcc044c55c5cd5d969d06a3667890e254ecbd748f3f1b3919d5cf7fb7a892",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:9d8fa96c116ed0f5a41e1e98a6062567d3c8301c1a1e963081fbda5a0c0aacf6",
        "sha256:403e937cb217614ddabcf6e908a58c32e7f823e806d25199ff11a5c3f4f68b8e",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:3bd9777add43523cb1be9392f88a05b5d5a8078de7bed5f6edf27847cb3280b0",
        "sha256:ba4ec1674f3ca9e4d958d36ad5ae661f31750306c2392c331b9c26043a26f4bc",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:0c9897e0d557e89abc4ad5520a44a8847878e85426f0f1351145334c4a742152",
        "sha256:15ca30450f216fd77198db6c4470f02f439f8d3f6bbdbf2325ca87d04456d097",
    ),
}

_PACKAGE_POLISH_2_FIXTURE_RECOVERY_TRANSITIONS = {
    ("vstd-package-worker-exchange", "FINBOT"): (
        "sha256:70a44e2be3ae28ded0fc7de968045b32f65b4a0b4b6ec5dc626bd72cb42a6ac8",
        "sha256:3cf12d37f94055ec3204342bdc70f5ad10c8278df447be19054973b55fcf68b6",
    ),
    ("vstd-package-worker-exchange", "MARKET"): (
        "sha256:b88ab3b172f6892660ca55f9c2821dbdaa9c491e08bb289b0cffbca92b33be57",
        "sha256:d5a6e429240ac7e710044454c6a7ad95ba6105879b29f27d7c564f1258697d4d",
    ),
    ("vstd-package-worker-exchange", "PROTOCOL"): (
        "sha256:a626508f2e60e14d641026d921624fbc0fb8e92f8c0c7432f4f19f5ccb8d8cd6",
        "sha256:b7ab40f985416024ef2e4fee3e3f5c040eb1cc3eb48b73fce6a93b6fe5562638",
    ),
    ("vstd-package-worker-exchange", "ROBOT"): (
        "sha256:6ea299e2d6da687954fc25bcf027a1a9328fe7be66d74402331e61c4cb492499",
        "sha256:d856dbaf0bc2851ed7c96f880da4069eaa175e9b273e58762a9a0b8927b5f942",
    ),
}


# Exact successor of the existing read-only admission producer.
_RECONCILER_NUMBERED_BINDING_DISPATCH_TRANSITIONS = {('vstd-repository-admission-reconciler', 'MEASUREMENT'): ('sha256:705074724d8bfe52f54d374689c1e47c1de73eb55b6ddfcb24de7f178acc91bc',
                                                           'sha256:f2fb2a5e92c9d3657bb58f2cc5ba4e50ad60006e9e7dd84a1ea940ddb34da284'),
 ('vstd-repository-admission-reconciler', 'POLICY'): ('sha256:303fef3d5dfd5885279db2cf4c2787703444c1392bca806ad8f84e9242cd98f3',
                                                      'sha256:1cfeed561b5b1579e8af364d977b2106717ddeb3cee23bf48ecb5d3860751669'),
 ('vstd-repository-admission-reconciler', 'PROTOCOL'): ('sha256:53a4c94313c4d162df1cf57667637e24879976ecb71ad6ee12c1d55f7d42afbf',
                                                        'sha256:f8f632c47e69cfa2f36c2d3d2d31edacc6f72765792566b10458a0461813b213'),
 ('vstd-repository-admission-reconciler', 'SENSOR'): ('sha256:4f890cc78aecbf63d8b52658968979de8123779f3abef5bae3fd593039175b24',
                                                      'sha256:39e05522e40322eb7d2d31cef9799715855f685a026b33916033d96d2f6e9753')}
_RECONCILER_NUMBERED_BINDING_DISPATCH_SOURCES = {'src/verifier/runtime/namespace_admission.py': 'sha256:566d3286d0175a60fbcd9205831bfb79ce1ad06bd4d3bc551ab6a0a8e76bde7c',
 'src/verifier/runtime/namespace_reconcile.mjs': 'sha256:36c44bbd4d140d4762f872815885d186c9cd4f3fa48d9ec5fd4f1857f2429d82',
 'src/verifier/runtime/package_admission.py': 'sha256:aa838a2fcf8f0c2032fe9f129b9e3db235295e6452e764ac80e20fe6dea488f2',
 'src/verifier/runtime/tier_zero_reconcile.mjs': 'sha256:9854c6bbdba01b75b62aebac39a6c20a00287932ef2feb9d860909a5dfbf3f24'}  # predecessor pin


# Exact successor selected after the current admission-owner source review.
_ADMISSION_REPAIR_DISPATCH_TRANSITIONS = {('vstd-repository-admission-reconciler', 'MEASUREMENT'): ('sha256:f2fb2a5e92c9d3657bb58f2cc5ba4e50ad60006e9e7dd84a1ea940ddb34da284',
                                                           'sha256:65ff6c7295a2b0462e155d7ecf0d150763213a23c6bf1833d03ebc4bba86b206'),
 ('vstd-repository-admission-reconciler', 'POLICY'): ('sha256:1cfeed561b5b1579e8af364d977b2106717ddeb3cee23bf48ecb5d3860751669',
                                                      'sha256:68c52cd833c169ac62601db5caf64d3c3ad8d4a358a297aea8ffe576b6f00156'),
 ('vstd-repository-admission-reconciler', 'PROTOCOL'): ('sha256:f8f632c47e69cfa2f36c2d3d2d31edacc6f72765792566b10458a0461813b213',
                                                        'sha256:fddad31ed1bf48a8383956ea0eae973130f9c720a0102433fb677670e9bf6fd7'),
 ('vstd-repository-admission-reconciler', 'SENSOR'): ('sha256:39e05522e40322eb7d2d31cef9799715855f685a026b33916033d96d2f6e9753',
                                                      'sha256:3b804429bbe6e674b834e5b5d7f44410e083bc22b1f75cdc168afa2b9aacee62')}
_ADMISSION_REPAIR_SOURCES = {'src/verifier/runtime/namespace_admission.py': 'sha256:c519cf69878120924221c5263c063c142663ad673263088e37d0de784d37e2f6',
 'src/verifier/runtime/namespace_reconcile.mjs': 'sha256:36c44bbd4d140d4762f872815885d186c9cd4f3fa48d9ec5fd4f1857f2429d82',
 'src/verifier/runtime/package_admission.py': 'sha256:3ad3a8c4b5b140cbcb3c82fd8197ca8f78dd87499c40399e0d2b8d75ecb6ceca',
 'src/verifier/runtime/tier_zero_reconcile.mjs': 'sha256:9854c6bbdba01b75b62aebac39a6c20a00287932ef2feb9d860909a5dfbf3f24'}  # predecessor pin
_ADMISSION_REPAIR_PRIMARY_TRANSITION = ('sha256:d0bd694933c8eeec342c2b11e2d7c29bcc5ae8eaee2765529295303d688b20f7', 'sha256:53d03ee18e88062a589bd78b036953757199a93fb76981edb766083720f4b788')
_ADMISSION_REPAIR_CHANGED_PATHS = frozenset(('src/verifier/runtime/namespace_admission.py', 'src/verifier/runtime/package_admission.py'))

_RELEASE_200_MARKER_LINEAGE_DISPATCH_TRANSITIONS = {
    ('vstd-repository-admission-reconciler', 'MEASUREMENT'): (
        'sha256:e4299ac9cd87fbeadef926893b913ac708265358964cc7b202f536cfa45da401',
        'sha256:cae40bcea21c10f4b9265ebf333098964885f851c93aa7d239b0ae8c661cea35',
    ),
    ('vstd-repository-admission-reconciler', 'POLICY'): (
        'sha256:588efe63643560fbf1d56480ec9b6a61ab924efa5ac40ad9624158876b969644',
        'sha256:77ba1ab36cb04a5a5bbefa7a9360afeba5a6fd28b5adc9f5736699fb9ed0e98c',
    ),
    ('vstd-repository-admission-reconciler', 'PROTOCOL'): (
        'sha256:9750915585fe1a3143cc8d8c5fd84bb73536a1c0f7ab7eb4712c34f2e676a3fd',
        'sha256:941d270a1d27f7017e16d5bc03bc9f688ef9593d61fd1d984bd91c66ed7f2345',
    ),
    ('vstd-repository-admission-reconciler', 'SENSOR'): (
        'sha256:929fa242ac3bafe2a43f7fc388d3f8f01b24813cf6578e956efc9ce2739acd79',
        'sha256:dabc1d2a7d6d4f6071d57bf0cdcb012efcb8525766604cab986fb19706958154',
    ),
}
_RELEASE_200_MARKER_LINEAGE_SOURCES = {
    'src/verifier/runtime/namespace_admission.py': 'sha256:ff21a89e3fb37e5a065f70fd74bfb8625d1459d5579c68b73587a471182e5288',
    'src/verifier/runtime/namespace_reconcile.mjs': 'sha256:36c44bbd4d140d4762f872815885d186c9cd4f3fa48d9ec5fd4f1857f2429d82',
    'src/verifier/runtime/package_admission.py': 'sha256:3ad3a8c4b5b140cbcb3c82fd8197ca8f78dd87499c40399e0d2b8d75ecb6ceca',
    'src/verifier/runtime/tier_zero_reconcile.mjs': 'sha256:9854c6bbdba01b75b62aebac39a6c20a00287932ef2feb9d860909a5dfbf3f24',  # predecessor pin
}
_RELEASE_200_MARKER_LINEAGE_PRIMARY_TRANSITION = (
    'sha256:ca1d187e4dee2597057b83173fb9f7ad4d15a7216affe9a14a8cc06770ec4024',
    'sha256:10dfe108359f88c60867cfce09defaad2dea9eca997366bbc1b1fc57009f08e3',
)
_RELEASE_200_MARKER_LINEAGE_CHANGED_PATHS = frozenset(('src/verifier/runtime/namespace_admission.py',))

# Polish 4: namespace admission accepts the Tier 4 ledger epoch.  Only the
# admission source digest changes; the reconciler roles and their reasons are
# replayed unchanged against the current admission bytes.
_PACKAGE_POLISH_4_ADMISSION_DISPATCH_TRANSITIONS = {
    ('vstd-repository-admission-reconciler', 'MEASUREMENT'): (
        'sha256:cae40bcea21c10f4b9265ebf333098964885f851c93aa7d239b0ae8c661cea35',
        'sha256:bdac8cdcea605b543eaa13662f5fc241ecea5d72cbdb83cd264385b9e5914d12',
    ),
    ('vstd-repository-admission-reconciler', 'POLICY'): (
        'sha256:77ba1ab36cb04a5a5bbefa7a9360afeba5a6fd28b5adc9f5736699fb9ed0e98c',
        'sha256:6975279269bb731097d9f4ecb1bc724e3ddfcc16602814cf4db6d0d8afd256aa',
    ),
    ('vstd-repository-admission-reconciler', 'PROTOCOL'): (
        'sha256:941d270a1d27f7017e16d5bc03bc9f688ef9593d61fd1d984bd91c66ed7f2345',
        'sha256:d5cf27b02032bff22cb5f73bcc9370b648d44295f2d0b227ae9afe1125ed78a2',
    ),
    ('vstd-repository-admission-reconciler', 'SENSOR'): (
        'sha256:dabc1d2a7d6d4f6071d57bf0cdcb012efcb8525766604cab986fb19706958154',
        'sha256:10fef2aef2446a4b316bfc8f4582fe4553278cad86c0ef99181c2a5552c7cfae',
    ),
}
_PACKAGE_POLISH_4_ADMISSION_SOURCES = {
    **_RELEASE_200_MARKER_LINEAGE_SOURCES,
    'src/verifier/runtime/namespace_admission.py': 'sha256:a06470ee962a81f287026ec914d714f6cb22242081c56fa70f9ba34d5ae0ea44',
}
_PACKAGE_POLISH_4_ADMISSION_PRIMARY_TRANSITION = (
    'sha256:10dfe108359f88c60867cfce09defaad2dea9eca997366bbc1b1fc57009f08e3',
    'sha256:8b6087dcb9c4a814add1740b0f47de9f28c0aca5c800aa3429de3774e0912ab2',
)

# The Tier 4 import-closure ledger adds one further reasons epoch to namespace
# admission.  Only the admission source digest changes; the reconciler's
# VERIFIER primary is replayed unchanged (its other roles are replayed by the
# source-successor family review).
_PACKAGE_TIER4_CLOSURE_ADMISSION_SOURCES = {
    'src/verifier/runtime/namespace_admission.py': 'sha256:4357850da9c049bb72576341fcc7c15c92f3cc65b99e1e595e163c53b38f198a',
    'src/verifier/runtime/namespace_reconcile.mjs': 'sha256:36c44bbd4d140d4762f872815885d186c9cd4f3fa48d9ec5fd4f1857f2429d82',
    'src/verifier/runtime/package_admission.py': 'sha256:47ecadcc9d641429a7550319e4641f74cad5ca8758e3f70541ade2c260c25184',
    'src/verifier/runtime/tier_zero_reconcile.mjs': 'sha256:9854c6bbdba01b75b62aebac39a6c20a00287932ef2feb9d860909a5dfbf3f24',  # predecessor pin
}
_PACKAGE_TIER4_CLOSURE_ADMISSION_PRIMARY_TRANSITION = (
    'sha256:eaba187c7046cfe33de491c875e4fead856ff3c101a83418c79495a374a7fbd8',
    'sha256:53eb8c7a8e800e27d4d61c118ddb362929c08623533c615699c6ad216d0ea598',
)


# The MODEL-3.2 Linux backend rewords one proposition, so the reconciler's copy of
# the obligation denominator moves to the reviewed successor slot digest.  Only
# tier_zero_reconcile.mjs changes; the reconciler's VERIFIER primary is replayed
# unchanged against the current bytes (its other roles are replayed by the
# source-successor family review).
_MODEL_HARDWARE_LINUX_ADMISSION_SOURCES = {
    'src/verifier/runtime/namespace_admission.py': 'sha256:4357850da9c049bb72576341fcc7c15c92f3cc65b99e1e595e163c53b38f198a',
    'src/verifier/runtime/namespace_reconcile.mjs': 'sha256:36c44bbd4d140d4762f872815885d186c9cd4f3fa48d9ec5fd4f1857f2429d82',
    'src/verifier/runtime/package_admission.py': 'sha256:47ecadcc9d641429a7550319e4641f74cad5ca8758e3f70541ade2c260c25184',
    'src/verifier/runtime/tier_zero_reconcile.mjs': 'sha256:8fca45534dbbb1705ceea7cef204524774e6c092bbfabc8a24d413e125acf89e',
}
_MODEL_HARDWARE_LINUX_ADMISSION_PRIMARY_TRANSITION = (
    'sha256:53eb8c7a8e800e27d4d61c118ddb362929c08623533c615699c6ad216d0ea598',
    'sha256:123c0fad7a34e30fffd97a44dba0328252eb6fba3d4d2f717526e26ee67ef814',
)
_MODEL_HARDWARE_LINUX_ADMISSION_CHANGED_PATHS = frozenset(('src/verifier/runtime/tier_zero_reconcile.mjs',))


# Exact graph-contract policy successor after the admission source repair.
_GRAPH_CONTRACT_ADMISSION_REPAIR_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:b39514c9c262ed603a73745493144803e700b009f26fe126df6c2706c0ffd68b",
        "sha256:c0b6e713c83d4b57402ccdddac76a00f95b727410ce2258774ee587cf4bc67d6",
    ),
}
_GRAPH_CONTRACT_ADMISSION_REPAIR_SOURCES = {
    "src/verifier/runtime/package_contract_coverage.py": "sha256:c0889df866c9e53b29b97821a8029ce6f40cd31f91bdfb71db7f470c076b52da",
    "src/verifier/runtime/package_contract_profiles.py": "sha256:50dfbf13d326e9e31c5ae2eddb1df92c84a269ac1a5ad1b466063f44f809c5a4",
    "src/verifier/runtime/package_graph_representation.py": "sha256:cbd48a370b94fccc976e60a0c9456bd39fe0d93fcfb25f7e74acb3b28a7b7498",
}

_RELEASE_200_GRAPH_CONTRACT_POLICY_TRANSITIONS = {
    ("vstd-package-graph-contract", "POLICY"): (
        "sha256:c46324491f5ceabcd506f370719ecbca3b38351eb1e4fbc788df7210629a5864",
        "sha256:3efc6061c7c1548c014eeee320fa3eab4034e5403f35a125e929063d0b96d596",
    ),
}
_RELEASE_200_GRAPH_CONTRACT_SOURCES = {
    "src/verifier/runtime/package_contract_coverage.py": "sha256:145191f5a32f659adff425e2084bf4c08b523f52796d841c824d85be2045a8a8",
    "src/verifier/runtime/package_contract_profiles.py": "sha256:9960c428babd13caa1ee83a9fde427b908a89daa05d8acf6b2d1537c49213e95",
    "src/verifier/runtime/package_graph_representation.py": "sha256:cbd48a370b94fccc976e60a0c9456bd39fe0d93fcfb25f7e74acb3b28a7b7498",
}


def _reviewed_dispatch_cells(root, previous, rows, files, *, publication=False):
    """Derive the enrolled roles and declarations from the current dispatch and graph sources."""
    operations = package_semantic_review_operations
    admission = package_semantic_review_admission
    expected = {}
    family_documents = {}
    for owner, family in (
        ("vstd-simulation", package_namespace_review),
        ("vstd-repository-admission-reconciler", package_semantic_review_verifier),
        ("vstd-invocation-ledger", package_namespace_review),
        ("vstd-native-gate-suite", package_semantic_review_verifier),
        ("vstd-package-worker-exchange", operations),
        ("vstd-policy-enforcement-engine", operations),
        ("vstd-namespace-rule-engine", admission),
        ("vstd-package-graph-contract", admission),
        ("vstd-package-instance-evidence", admission),
        ("vstd-dataset-provenance-policy", package_semantic_review_records),
    ):
        if owner not in previous or owner not in rows:
            continue
        prior, row = previous[owner], rows[owner]
        retained_path = "src/verifier/runtime/retained_request_execution.py"
        reviewed = (_COMMISSIONED_DISPATCH_TRANSITIONS, _DISPATCH_REVIEW_TRANSITIONS,
                    _RETAINED_REQUEST_DISPATCH_TRANSITIONS,
                    _PROVENANCE_RULE_DISPATCH_TRANSITIONS, _HOST_PHASE_SOURCE_TRANSITIONS,
                    _PROVENANCE_CALL_EVIDENCE_TRANSITIONS, _FIXTURE_GRAPH_CONTRACT_DISPATCH_TRANSITIONS,
                    _NATIVE_GATE_FIXTURE_PHASE_TRANSITIONS, _SIMULATION_MEASUREMENT_SOURCE_TRANSITIONS,
                    _FIXTURE_RECOVERY_FIELD_REVIEW, _PEER_RECOVERY_DISPATCH_TRANSITIONS,
                    _WAVE1_DISPATCH_TRANSITIONS, _AUTHORITY_FIELD_COVERAGE_DISPATCH_TRANSITIONS, _JOINED_GRAPH_CONTRACT_SOURCE_TRANSITIONS, _PRESENTATION_GATE_SOURCE_TRANSITIONS)
        reviewed += (_R26_PAGES_MARKER_WORKER_ROLE_TRANSITIONS, _FIXTURE_PAGES_ONLY_ROLE_TRANSITIONS, _FIXTURE_PAGES_SCHEMA_ROLE_TRANSITIONS, _FIXTURE_RETAINED_FACET_DOCUMENTARY_ROLE_TRANSITIONS, _FIXTURE_NO_LINK_DOCUMENTARY_ROLE_TRANSITIONS, _PACKAGE_POLISH_2_FIXTURE_RECOVERY_TRANSITIONS, _FIXTURE_DOCUMENTARY_COHORT_ROLE_TRANSITIONS, _FIXTURE_DOCUMENTARY_PILOT_ROLE_TRANSITIONS, _FIXTURE_RECOVERY_LEDGER_ROLE_TRANSITIONS, _HISTORY_SOURCE_REOPENINGS, _WINDOWS_FIXTURE_SOURCE_ROLE_TRANSITIONS,
                     _GRAPH_CONTRACT_PROFILE_POLICY_TRANSITIONS, _GRAPH_CONTRACT_COVERAGE_POLICY_TRANSITIONS,
                     _NEXT_TEN_FIXTURE_OBSERVER_GRAPH_POLICY_TRANSITIONS, _R26_PAGES_MARKER_OBSERVER_GRAPH_POLICY_TRANSITIONS, _PAGES_ONLY_OBSERVER_GRAPH_POLICY_TRANSITIONS, _PAGES_SCHEMA_OBSERVER_GRAPH_POLICY_TRANSITIONS, _RETAINED_FACET_DIRECT_OBSERVER_GRAPH_POLICY_TRANSITIONS, _FIXTURE_COHORT_OBSERVER_GRAPH_POLICY_TRANSITIONS, _GRAPH_CONTRACT_OBSERVER_POLICY_TRANSITIONS, _MANIFEST_PERMISSION_GRAPH_POLICY_TRANSITIONS,
                     _DOCUMENTARY_FIELD_POLICY_TRANSITIONS, _TEST_PARTITION_POLICY_TRANSITIONS, _ASSET_PARTITION_POLICY_TRANSITIONS,
                     _WORKER_LIVENESS_DISPATCH_TRANSITIONS, _LEDGER_RECOVERY_DISPATCH_TRANSITIONS, _LEDGER_HISTORY_AUTHORITY_DISPATCH_TRANSITIONS, _PROVENANCE_LOCAL_FIELDS_GRAPH_POLICY_TRANSITIONS, _DOCUMENTARY_ABSENCE_ROUTE_POLICY_TRANSITIONS,
                     _AUTHORED_FAMILY_VISIBILITY_GRAPH_POLICY_TRANSITIONS,
                     _POLICY_ENFORCEMENT_DISPATCH_TRANSITIONS)
        if (owner == "vstd-repository-admission-reconciler"
                and all(files.get(path) == digest for path, digest in _RECONCILER_NUMBERED_BINDING_DISPATCH_SOURCES.items())):
            reviewed += (_RECONCILER_NUMBERED_BINDING_DISPATCH_TRANSITIONS,)
        if (owner == "vstd-repository-admission-reconciler"
                and all(files.get(path) == digest for path, digest in _ADMISSION_REPAIR_SOURCES.items())):
            reviewed += (_ADMISSION_REPAIR_DISPATCH_TRANSITIONS,)
        if (owner == "vstd-repository-admission-reconciler"
                and all(files.get(path) == digest for path, digest in _RELEASE_200_MARKER_LINEAGE_SOURCES.items())):
            reviewed += (_RELEASE_200_MARKER_LINEAGE_DISPATCH_TRANSITIONS,)
        if (owner == "vstd-repository-admission-reconciler"
                and all(files.get(path) == digest for path, digest in _PACKAGE_POLISH_4_ADMISSION_SOURCES.items())):
            reviewed += (_PACKAGE_POLISH_4_ADMISSION_DISPATCH_TRANSITIONS,)
        if (owner == "vstd-package-graph-contract"
                and all(files.get(path) == digest for path, digest in _GRAPH_CONTRACT_ADMISSION_REPAIR_SOURCES.items())):
            reviewed += (_GRAPH_CONTRACT_ADMISSION_REPAIR_POLICY_TRANSITIONS,)
        if (owner == "vstd-package-graph-contract"
                and all(files.get(path) == digest for path, digest in _RELEASE_200_GRAPH_CONTRACT_SOURCES.items())):
            reviewed += (_RELEASE_200_GRAPH_CONTRACT_POLICY_TRANSITIONS,)
        if publication:
            reviewed += (_COMMISSIONED_PUBLISHED_ROLES, _HISTORY_SOURCE_PUBLISHED,)
        if (owner == "vstd-namespace-rule-engine"
                and all(files.get(path) == digest for path, digest in _NAMESPACE_RULE_ENGINE_SOURCE_PINS.items())):
            reviewed += (_NAMESPACE_RULE_ENGINE_POLICY_TRANSITIONS,)
        if (owner == "vstd-namespace-rule-engine"
                and all(files.get(path) == digest for path, digest in _JOINED_AUDIT_RULE_ENGINE_SOURCE_PINS.items())):
            reviewed += (_JOINED_AUDIT_RULE_ENGINE_POLICY_TRANSITIONS,)
        if (owner == "vstd-namespace-rule-engine"
                and all(files.get(path) == digest for path, digest in _PRESET_RULE_ENGINE_SOURCE_PINS.items())):
            reviewed += (_PRESET_RULE_ENGINE_POLICY_TRANSITIONS,)
        if (owner == "vstd-namespace-rule-engine"
                and all(files.get(path) == digest for path, digest in _WRITE_BOUND_RULE_ENGINE_SOURCE_PINS.items())):
            reviewed += (_WRITE_BOUND_RULE_ENGINE_POLICY_TRANSITIONS,)
        if (owner == "vstd-namespace-rule-engine"
                and all(files.get(path) == digest for path, digest in _SPEED_RULE_ENGINE_SOURCE_PINS.items())):
            reviewed += (_SPEED_RULE_ENGINE_POLICY_TRANSITIONS,)
        if (owner == "vstd-namespace-rule-engine"
                and all(files.get(path) == digest for path, digest in _VIEW_RULE_ENGINE_SOURCE_PINS.items())):
            reviewed += (_VIEW_RULE_ENGINE_POLICY_TRANSITIONS,)
        roles = [(kind, table) for table in reviewed for key, kind in table if key == owner
                 and value_digest(prior["classification"].get(kind)) == table[key, kind][0]]
        if not roles:
            continue
        if family not in family_documents:
            family_documents[family] = family.review_document(root) if family is admission else family.review_document()
        review = family_documents[family][owner]
        paths = set(review["owned_paths"])
        added = set()
        if owner == "vstd-invocation-ledger":
            added.add("src/verifier/runtime/local_ledger_history.py")
        elif family is operations and any(table is _COMMISSIONED_DISPATCH_TRANSITIONS or table is _COMMISSIONED_PUBLISHED_ROLES
                                        for _, table in roles):
            if (not _COMMISSIONED_FIXTURE_SOURCES.keys() <= paths
                    or any(files.get(path) != digest for path, digest in _COMMISSIONED_FIXTURE_SOURCES.items())):
                continue
            added.update(_COMMISSIONED_FIXTURE_SOURCES)
        elif family is operations and any(table in (_DISPATCH_REVIEW_TRANSITIONS, _RETAINED_REQUEST_DISPATCH_TRANSITIONS)
                                          for _, table in roles):
            added.add(retained_path if retained_path in paths
                      else "src/verifier/runtime/transaction_authority_execution.py")
        if (any(item["object_id"] != owner or item["kind"] != review["primary_kind"] for item in (prior, row))
                or operations._owned_file_paths(prior) != paths - added or operations._owned_file_paths(row) != paths
                or any(paths.intersection(operations._owned_file_paths(other)) for key, other in rows.items() if key != owner)):
            continue
        refs = _owned_current_evidence(root, row, files, tuple(sorted(paths)), "PACKAGE_DISPATCH_REVIEW")
        by_path = {ref["path"]: ref for ref in refs}
        for kind, transitions in roles:
            role = review["classification"][kind]
            evidence = [by_path[path] for path in role["evidence_paths"]]
            decision = {"status": role["status"], "reason": role["reason"], "evidence": evidence}
            compiled = {**decision, "reason": _compiled_classification_reason(role["status"], role["reason"])}
            if value_digest(compiled) != transitions[owner, kind][1]:
                continue
            bindings = {}
            if role["status"] == "APPLIES":
                for name, fields in review["declarations"].items():
                    if not name.startswith(kind + "-"):
                        continue
                    value = {"reason": role["reason"] + _PACKAGE_REVIEW_OBLIGATION_SUFFIXES[family],
                             "declaration": fields, "evidence": evidence}
                    prior_binding = prior["obligations"].get(name)
                    expected_prior = {**value, "evidence": prior["classification"][kind]["evidence"]}
                    peer_updated = (
                        transitions is _PEER_RECOVERY_DISPATCH_TRANSITIONS
                        and type(prior_binding) is dict
                        and prior_binding.get("reason") == value["reason"]
                        and prior_binding.get("evidence") == prior["classification"][kind]["evidence"]
                        and value_digest(prior_binding) == _PEER_RECOVERY_UPDATED_DECLARATIONS.get((owner, name))
                    )
                    progress_updated = (
                        transitions is _WORKER_LIVENESS_DISPATCH_TRANSITIONS
                        and owner == "vstd-package-worker-exchange" and name == _WORKER_LIVENESS_FAMILY
                        and type(prior_binding) is dict
                        and value_digest(prior_binding) == _WORKER_PREVIOUS_LIVENESS_BINDING
                        and {**prior_binding, "declaration": {
                            **prior_binding["declaration"], "liveness": value["declaration"]["liveness"],
                        }} == expected_prior
                    )
                    if prior_binding != expected_prior and not (peer_updated or progress_updated):
                        raise ValueError("PACKAGE_DISPATCH_REVIEW_PRIOR_DECLARATION_DIFFERS:" + name)
                    bindings[name] = value
            expected[owner, kind] = (decision, bindings)
        if (owner, "POLICY") in _POLICY_ENFORCEMENT_DISPATCH_TRANSITIONS and (owner, "POLICY") in expected:
            for (role_owner, kind), (opening_digest, current_digest) in _POLICY_ENGINE_ROLE_TRANSITIONS.items():
                opening = prior["classification"].get(kind)
                if role_owner != owner or value_digest(opening) != opening_digest:
                    continue
                decision = {**opening, "evidence": [by_path[ref["path"]] for ref in opening["evidence"]]}
                if value_digest(decision) == current_digest:
                    expected[owner, kind] = (decision, {})
        line_tables = []
        if (owner, "POLICY") in _NAMESPACE_RULE_ENGINE_POLICY_TRANSITIONS and (owner, "POLICY") in expected:
            line_tables.append(_NAMESPACE_RULE_ENGINE_LINE_TRANSITIONS)
        if (owner, "POLICY") in _JOINED_AUDIT_RULE_ENGINE_POLICY_TRANSITIONS and (owner, "POLICY") in expected:
            line_tables.append(_JOINED_AUDIT_RULE_ENGINE_LINE_TRANSITIONS)
        if (owner, "POLICY") in _PRESET_RULE_ENGINE_POLICY_TRANSITIONS and (owner, "POLICY") in expected:
            line_tables.append(_PRESET_RULE_ENGINE_LINE_TRANSITIONS)
        if (owner, "POLICY") in _WRITE_BOUND_RULE_ENGINE_POLICY_TRANSITIONS and (owner, "POLICY") in expected:
            line_tables.append(_WRITE_BOUND_RULE_ENGINE_LINE_TRANSITIONS)
        if (owner, "POLICY") in _SPEED_RULE_ENGINE_POLICY_TRANSITIONS and (owner, "POLICY") in expected:
            line_tables.append(_SPEED_RULE_ENGINE_LINE_TRANSITIONS)
        if (owner, "POLICY") in _VIEW_RULE_ENGINE_POLICY_TRANSITIONS and (owner, "POLICY") in expected:
            line_tables.append(_VIEW_RULE_ENGINE_LINE_TRANSITIONS)
        for line_table in line_tables:
            for (role_owner, kind), (opening_digest, successor_digest) in line_table.items():
                opening = prior["classification"].get(kind)
                if (role_owner != owner or value_digest(opening) != opening_digest
                        or any(key.startswith(kind + "-") for key in prior["obligations"])
                        or any(key.startswith(kind + "-") for key in row["obligations"])):
                    continue
                decision = {**opening, "evidence": [by_path[ref["path"]] for ref in opening["evidence"]]}
                if value_digest(decision) == successor_digest:
                    expected[owner, kind] = (decision, {})
    return expected


def _readopt_dispatch_cells(root, previous, rows, files, gaps, reviewed):
    for (owner, kind), (decision, bindings) in _reviewed_dispatch_cells(root, previous, rows, files).items():
        row = rows[owner]
        selected = [gap for gap in gaps if gap["object_id"] == owner and kind in gap["classifications"]]
        if bindings:
            markers = [{"status": "UNRESOLVED", "evidence": [], "reason":
                        f"Reopened: the semantics of {gap['path']} changed after this answer was reviewed, "
                        "so it is not inherited and must be reviewed again."} for gap in selected]
            if not selected:
                continue
            if row["classification"].get(kind) not in markers:
                raise ValueError("PACKAGE_DISPATCH_REVIEW_REOPENING_DIFFERS:" + kind)
            for name, value in bindings.items():
                blank = {"reason": "", "evidence": [], "declaration": dict.fromkeys(value["declaration"], "")}
                updated = (
                    (owner, name) in _PEER_RECOVERY_UPDATED_DECLARATIONS
                    and row["obligations"].get(name) == value
                    and all(name in g.get("readopted_obligations", ()) for g in selected)
                    and not any(name in g["obligations"] for g in selected)
                )
                if not updated and (row["obligations"].get(name) != blank or not any(name in g["obligations"] for g in selected)):
                    raise ValueError("PACKAGE_DISPATCH_REVIEW_BINDING_DIFFERS:" + name)
            row["classification"][kind] = decision
            row["obligations"].update(deepcopy(bindings))
            for gap in selected:
                gap["classifications"].remove(kind)
                gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})
                affected = set(gap["obligations"]).intersection(bindings)
                gap["obligations"] = sorted(set(gap["obligations"]) - affected)
                gap["readopted_obligations"] = sorted(set(gap.get("readopted_obligations", ())) | affected)
        elif selected and (decision["status"] == "DOES_NOT_APPLY" or (owner, kind) in _POLICY_ENGINE_ROLE_TRANSITIONS
                           or (owner, kind) in _NAMESPACE_RULE_ENGINE_LINE_TRANSITIONS):
            markers = [{"status": "UNRESOLVED", "evidence": [], "reason":
                        f"Reopened: the semantics of {gap['path']} changed after this answer was reviewed, "
                        "so it is not inherited and must be reviewed again."} for gap in selected]
            if row["classification"].get(kind) not in markers:
                raise ValueError("PACKAGE_DISPATCH_REVIEW_REOPENING_DIFFERS:" + kind)
            row["classification"][kind] = decision
            for gap in selected:
                gap["classifications"].remove(kind)
                gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})
        elif row["classification"].get(kind) not in (decision, {**decision, "reason":
                _compiled_classification_reason(decision["status"], decision["reason"])}):
            continue
        _remember_reviewed_classification(reviewed, owner, kind, decision, "dispatch source review")


_WINDOWS_REVIEWED_RUNTIME_PRIMARIES = {
    "vstd-package-kind-requirements": (
        "sha256:c7b9bf6f6914cf47c908a149fcac0772d445f403b76f380a1a04d60fedb6ab61",
        "sha256:3fcfebeb6f836aa012ac94a16af5229818c8ae0ede1c1a6932c54eb9c6e8d40a",
        "src/verifier/runtime/package_kind_requirements.py",
    ),
    "vstd-accessibility-artifact-reader": (
        "sha256:f505b9d8dd51f4c3e79033b401ca4b85f5983d8eaf15ffd08e56df92f338c3e5",
        "sha256:4a09abf0bf68602383edbd3bc5deb6bb2e07bc79f7222e27a0b0c4a85550cbba",
        "src/verifier/runtime/accessibility_cli.py",
    ),
    "vstd-package-source-profile-pending-codec": (
        "sha256:03f5a29815ae63ebd5457da80c9dc5792a072ec00ebcbca3681ac24132a5d0f2",
        "sha256:007813b86bf003bd4134954fe72afe2ed256a79216b4f3d1c475fb82cc2a8e5d",
        "src/verifier/runtime/package_source_profile_carry.py",
    ),
    "vstd-repository-admission-reconciler": (
        "sha256:be5f99442dbe58a64dacac39567c64ddd848068c0c08f928fd72ce484187c04f",
        "sha256:e646b91e5de12bda15d1d1f32a6f481f1587b40cab3a4c8cd5ec559dc666e585",
        "src/verifier/runtime/package_admission.py",
    ),
    # Agent update (Claude, 2026-12-25), not yet read by Tyler: the run-scoped
    # normalization memo in namespace_manifest.py.  The audited runtime profile,
    # replayed on the new bytes, gives this exact VERIFIER answer with only that
    # file's evidence digest moved.
    "vstd-manifest-admission": (
        "sha256:3881c59ec403a574356b25f54693503d62992830caea8e3a27a91e5ba2864c39",
        "sha256:eca11c891bd740207889f806234eac4e5dd614ac6412255f946c986346f25fd3",
        "src/verifier/runtime/namespace_manifest.py",
    ),
}


_RECONCILER_NUMBERED_PRIMARY_TRANSITION = ('sha256:e646b91e5de12bda15d1d1f32a6f481f1587b40cab3a4c8cd5ec559dc666e585', 'sha256:d0bd694933c8eeec342c2b11e2d7c29bcc5ae8eaee2765529295303d688b20f7')
_RECONCILER_NUMBERED_PRIMARY_PATHS = frozenset(('src/verifier/runtime/namespace_admission.py', 'src/verifier/runtime/namespace_reconcile.mjs'))


def _reviewed_normalized_kind_primary(root, prior, current, rows, inventory):
    """Reproduce this one primary from its checked source and normalized inventory."""
    from verifier.runtime import package_original_kind_catalog_runtime as catalog
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = "vstd-package-kind-requirements"
    path = "src/verifier/runtime/package_kind_requirements.py"
    prior_digest, expected_inventory, _ = _WINDOWS_REVIEWED_RUNTIME_PRIMARIES[owner]
    reviewed_preimages = {
        prior_digest: "sha256:09a2ad5a77765833d000397e855afee0cdeaf01645e90cb8d452b418487be012",
        "sha256:9ba55549319363345bd6d72527aa2e3dd7ae034e05e07f00a1b813cfb6aa4594":
            "sha256:0c95de9ab17a681afc58735f64374eea946a399584db8ca05190de70429acc8e",
        "sha256:bf3c12ab2b7d2de68bbad6e27a037e96a3e62a9dcc19ea7526a4d31be41ac4a3":
            "sha256:b795f1a59d6177f7e243992cbe7abba6fba6bfb882f64f23612a02672dc40d8e",
    }
    if (prior.get("object_id") != owner or current.get("object_id") != owner
            or prior.get("kind") != "VERIFIER" or current.get("kind") != "VERIFIER"):
        return None
    old = prior["classification"]["VERIFIER"]
    source = reviewed_preimages.get(value_digest(old))
    if source is None or old["evidence"] != [{"path": path, "sha256": source}]:
        return None
    owned = {surface[5:] for surface in current["surfaces"] if surface.startswith("file:")}
    old_owned = {surface[5:] for surface in prior["surfaces"] if surface.startswith("file:")}
    if (owned != {path} or old_owned != owned
            or any("file:" + path in row["surfaces"] for key, row in rows.items() if key != owner)):
        return None
    opening = pending_carry._read_review_source(root, path)
    digest = bytes_digest(opening)
    if inventory.get(path) != digest:
        return None
    evidence = [{"path": path, "sha256": digest}]
    if _controller_review_inventory(root, inventory, evidence) != expected_inventory:
        return None
    seed = {**current, "classification": {}, "obligations": {}}
    proof = apply_original_kind_profile(root, {owner: seed}, inventory, catalog.RUNTIME_PARTIAL_PROFILE,
                                        selected_object_ids=(owner,))[owner]["classification"]["VERIFIER"]
    proof = {**proof, "reason": _compiled_classification_reason(proof["status"], proof["reason"])}
    if proof != {**old, "evidence": evidence}:
        return None
    if (pending_carry._read_review_source(root, path) != opening
            or _controller_review_inventory(root, inventory, evidence) != expected_inventory):
        raise ValueError("PACKAGE_KIND_PRIMARY_SOURCE_MOVED")
    return proof


def _windows_reviewed_runtime_primary(root, prior, current, inventory):
    from verifier.runtime import package_original_kind_catalog_runtime as catalog
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = prior["object_id"]
    transition = _WINDOWS_REVIEWED_RUNTIME_PRIMARIES.get(owner)
    if transition is None or owner != current["object_id"]:
        return None
    before, after, path = transition
    old = prior["classification"]["VERIFIER"]
    changed_paths = {path}
    if (owner == "vstd-repository-admission-reconciler"
            and value_digest(old) == _RECONCILER_NUMBERED_PRIMARY_TRANSITION[0]
            and all(inventory.get(name) == digest for name, digest in _RECONCILER_NUMBERED_BINDING_DISPATCH_SOURCES.items())):
        before, after = _RECONCILER_NUMBERED_PRIMARY_TRANSITION
        changed_paths = _RECONCILER_NUMBERED_PRIMARY_PATHS
    if (owner == "vstd-repository-admission-reconciler"
            and value_digest(old) == _ADMISSION_REPAIR_PRIMARY_TRANSITION[0]
            and all(inventory.get(name) == digest for name, digest in _ADMISSION_REPAIR_SOURCES.items())):
        before, after = _ADMISSION_REPAIR_PRIMARY_TRANSITION
        changed_paths = _ADMISSION_REPAIR_CHANGED_PATHS
    if (owner == "vstd-repository-admission-reconciler"
            and value_digest(old) == _RELEASE_200_MARKER_LINEAGE_PRIMARY_TRANSITION[0]
            and all(inventory.get(name) == digest for name, digest in _RELEASE_200_MARKER_LINEAGE_SOURCES.items())):
        before, after = _RELEASE_200_MARKER_LINEAGE_PRIMARY_TRANSITION
        changed_paths = _RELEASE_200_MARKER_LINEAGE_CHANGED_PATHS
    if (owner == "vstd-repository-admission-reconciler"
            and value_digest(old) == _PACKAGE_POLISH_4_ADMISSION_PRIMARY_TRANSITION[0]
            and all(inventory.get(name) == digest for name, digest in _PACKAGE_POLISH_4_ADMISSION_SOURCES.items())):
        before, after = _PACKAGE_POLISH_4_ADMISSION_PRIMARY_TRANSITION
        changed_paths = _RELEASE_200_MARKER_LINEAGE_CHANGED_PATHS
    if (owner == "vstd-repository-admission-reconciler"
            and value_digest(old) == _PACKAGE_TIER4_CLOSURE_ADMISSION_PRIMARY_TRANSITION[0]
            and all(inventory.get(name) == digest for name, digest in _PACKAGE_TIER4_CLOSURE_ADMISSION_SOURCES.items())):
        before, after = _PACKAGE_TIER4_CLOSURE_ADMISSION_PRIMARY_TRANSITION
        changed_paths = _RELEASE_200_MARKER_LINEAGE_CHANGED_PATHS
    if (owner == "vstd-repository-admission-reconciler"
            and value_digest(old) == _MODEL_HARDWARE_LINUX_ADMISSION_PRIMARY_TRANSITION[0]
            and all(inventory.get(name) == digest for name, digest in _MODEL_HARDWARE_LINUX_ADMISSION_SOURCES.items())):
        before, after = _MODEL_HARDWARE_LINUX_ADMISSION_PRIMARY_TRANSITION
        changed_paths = _MODEL_HARDWARE_LINUX_ADMISSION_CHANGED_PATHS
    if value_digest(old) != before or not isinstance(current["surfaces"], list):
        return None
    owned = {s[5:] for s in current["surfaces"] if s.startswith("file:")}
    old_owned = {s[5:] for s in prior["surfaces"] if s.startswith("file:")}
    refs = {ref["path"]: ref["sha256"] for ref in old["evidence"]}
    if (owned != old_owned or owned != set(refs)
            or {p for p in owned if refs[p] != inventory.get(p)} != changed_paths
            or any(bytes_digest(pending_carry._read_review_source(root, p)) != inventory.get(p) for p in owned)):
        return None
    seed = {**current, "classification": {}, "obligations": {}}
    proof = apply_original_kind_profile(root, {owner: seed}, inventory, catalog.RUNTIME_PARTIAL_PROFILE,
                                        selected_object_ids=(owner,))[owner]["classification"]["VERIFIER"]
    proof = {**proof, "reason": _compiled_classification_reason(proof["status"], proof["reason"])}
    if (value_digest(proof) != after or proof != {**old, "evidence": [
            {"path": ref["path"], "sha256": inventory[ref["path"]]} for ref in old["evidence"]]}):
        return None
    return proof


def _readopt_portable_reader_commands(root, previous, rows, files, gaps, reviewed):
    """Reopen the original command declarations on the selected portable reader source."""
    owner = "vstd-accessibility-artifact-reader"
    prior, row = previous.get(owner), rows.get(owner)
    if prior is None or row is None:
        return
    matching = [gap for gap in gaps if gap["object_id"] == owner]
    if len(matching) != 1:
        return
    gap = matching[0]
    owned = {s for s in row["surfaces"] if s.startswith("file:")}
    current_primary = row["classification"]["VERIFIER"]
    compiled_primary = {
        **current_primary,
        "reason": _compiled_classification_reason(current_primary["status"], current_primary["reason"]),
    }
    if (owned != {"file:src/verifier/runtime/accessibility_cli.py"}
            or any(owned.intersection(other["surfaces"]) for key, other in rows.items() if key != owner)
            or "VERIFIER" not in gap.get("readopted_classifications", ())
            or _windows_reviewed_runtime_primary(root, prior, row, files) != compiled_primary):
        return
    if row["object_id"] != owner or prior["object_id"] != owner:
        return
    family = package_semantic_review_commands
    roles = family.REVIEW_KINDS
    path = "src/verifier/runtime/accessibility_cli.py"
    if (gap["object_id"] != owner or gap["path"] != path or gap["stage"] != "source_semantics"
            or gap["gap"] != "SOURCE_SEMANTICS_CHANGED" or not set(roles).issubset(gap["classifications"])
            or value_digest(prior["obligations"]) != "sha256:17d4366353e7a1c4a26f311123cddf95c8d5351b264a1671c07eee0fb76f3f8d"
            or value_digest(row["obligations"]) != "sha256:c8c8a80b189afe2b4a5f6c9e3e3b5d2ac85f60a2c1f3025d6a175333208c0ec3"
            or not set(row["obligations"]).issubset(gap["obligations"])):
        return
    reopened = {"status": "UNRESOLVED", "evidence": [], "reason":
        f"Reopened: the semantics of {path} changed after this answer was reviewed, "
        "so it is not inherited and must be reviewed again."}
    seed = {**row, "classification": {}, "obligations": {}}
    decisions, bindings = {}, {}
    for kind in roles:
        if row["classification"][kind] != reopened:
            return
        selected = _canonical_review_selection(root, seed, files, family, kind,
                                               "PACKAGE_READER_COMMAND", refresh_reviewed=True)
        decision = selected["decision"]
        old = prior["classification"][kind]
        if old != {**decision, "evidence": old["evidence"],
                   "reason": _compiled_classification_reason(decision["status"], decision["reason"])}:
            return
        decisions[kind] = decision
        for key, answer in selected["bindings"].items():
            binding = {**answer, "reason": family._obligation_reason(family._REVIEWS[owner], kind)}
            if prior["obligations"][key] != {**binding, "evidence": old["evidence"]}:
                return
            bindings[key] = binding
    if set(bindings) != set(row["obligations"]):
        return
    row["classification"].update(decisions)
    row["obligations"].update(bindings)
    for kind, decision in decisions.items():
        _remember_reviewed_classification(reviewed, owner, kind, decision, "command source review")
    for field, selected in (("classifications", decisions), ("obligations", bindings)):
        gap[field] = sorted(set(gap[field]).difference(selected))
        adopted = "readopted_" + field
        gap[adopted] = sorted(set(gap.get(adopted, ())).union(selected))

    _readopt_portable_reader_runtime_roles(root, prior, row, files, gap, reviewed, reopened)


def _readopt_portable_reader_runtime_roles(root, prior, row, files, gap, reviewed, reopened):
    from verifier.runtime import package_original_kind_catalog_runtime as catalog
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = "vstd-accessibility-artifact-reader"
    path = "src/verifier/runtime/accessibility_cli.py"
    records = [record for record in catalog.validate_behavioral_evidence(root) if record.object_id == owner]
    roles = sorted(record.kind for record in records)
    if (len(roles) != 24 or set(roles) != set(gap["classifications"])
            or value_digest({kind: prior["classification"][kind] for kind in roles}) != "sha256:6a05571658576719f10547671c40f5b31b9170b3f0ec3aba47a4b09b8a7d1006"
            or any(row["classification"][kind] != reopened for kind in roles)
            or any(record.path != path or record.sha256 != files.get(path) for record in records)):
        return
    profile = catalog.RUNTIME_PARTIAL_PROFILE
    seed = {**row, "classification": {}, "obligations": {}}
    supplied = apply_original_kind_profile(root, {owner: seed}, files, profile,
                                           selected_object_ids=(owner,))[owner]["classification"]
    for kind in roles:
        old, new = prior["classification"][kind], supplied[kind]
        if (new["status"] != "APPLIES" or new["evidence"] != [{"path": path, "sha256": files[path]}]
                or old != {**new, "evidence": old["evidence"],
                           "reason": _compiled_classification_reason(new["status"], new["reason"])}):
            return
    for kind in roles:
        row["classification"][kind] = supplied[kind]
        _remember_reviewed_classification(reviewed, owner, kind, supplied[kind], profile.profile_id)
    gap["classifications"] = []
    gap["readopted_classifications"] = sorted(set(gap["readopted_classifications"]).union(roles))

def _readopt_polish_controller_runtime_receipt(root, rows, previous, files, gaps, reviewed):
    """Readopt the polish controller RECEIPT after exact behavioral re-audit.

    The Tier 4 source-representation closure route admits a tier-4 slug for
    conditional source bindings in the report validator.  The validator's
    publication rejection receipt check, the behavioral anchor and the reviewed
    runtime decision are unchanged; only the validator's bytes moved.
    """
    from verifier.runtime import package_original_kind_catalog_runtime as rt
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = "vstd-package-polish-controller"
    kind = "RECEIPT"
    path = "src/verifier/runtime/package_polish_schema_validation.py"
    selected = [g for g in gaps if g["object_id"] == owner and kind in g["classifications"]]
    if not selected:
        return
    prior, row = previous.get(owner), rows.get(owner)
    if (prior is None or row is None or prior.get("object_id") != owner or row.get("object_id") != owner
            or prior.get("kind") != row.get("kind")):
        raise ValueError("PACKAGE_POLISH_RUNTIME_RECEIPT_OWNER_DIFFERS")
    reviewed_pair = {
        "sha256:6e58b7cdfbb22b1cda793e309889443c9a928723d71595224f582b13c190ea06": (
            "sha256:fb687061db7cf623f771c7aca606c1b716a5b87926118359585dc6fc3585e127",
            "sha256:04e56b86109bdc7273c1fbe9a6769a82bc0caddda712d8759e883f6d89e2f2b3",
        ),
    }.get(value_digest(prior["classification"].get(kind)))
    if reviewed_pair is None:
        return
    expected_sha, expected_decision = reviewed_pair
    if (len(selected) != 1 or selected[0].get("path") != path
            or (selected[0].get("stage"), selected[0].get("gap")) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
            or files.get(path) != expected_sha):
        raise ValueError("PACKAGE_POLISH_RUNTIME_RECEIPT_SCOPE_DIFFERS")
    raw = (root / path).read_bytes()
    if bytes_digest(raw) != expected_sha:
        raise ValueError("PACKAGE_POLISH_RUNTIME_RECEIPT_SOURCE_DIFFERS")
    if ("file:" + path not in prior.get("surfaces", ())
            or "file:" + path not in row.get("surfaces", ())
            or any("file:" + path in other.get("surfaces", ())
                   for key, other in (*previous.items(), *rows.items()) if key != owner)):
        raise ValueError("PACKAGE_POLISH_RUNTIME_RECEIPT_OWNERSHIP_DIFFERS")
    marker = {"status": "UNRESOLVED", "evidence": [], "reason":
              f"Reopened: the semantics of {path} changed after this answer was reviewed, "
              "so it is not inherited and must be reviewed again."}
    if row["classification"].get(kind) != marker:
        raise ValueError("PACKAGE_POLISH_RUNTIME_RECEIPT_REOPENING_DIFFERS")
    record = rt._BEHAVIORAL_BY_CELL.get((owner, kind))
    if (record is None or record.path != path or record.sha256 != expected_sha
            or record.anchor not in raw.decode("utf-8")):
        raise ValueError("PACKAGE_POLISH_RUNTIME_RECEIPT_EVIDENCE_DIFFERS")
    decision = apply_original_kind_profile(
        root, {owner: {**row, "classification": {}, "obligations": {}}},
        files, rt.RUNTIME_PARTIAL_PROFILE, selected_object_ids=(owner,),
    )[owner]["classification"][kind]
    if (decision.get("status") != "APPLIES"
            or decision.get("evidence") != [{"path": path, "sha256": expected_sha}]
            or value_digest(decision) != expected_decision):
        raise ValueError("PACKAGE_POLISH_RUNTIME_RECEIPT_REPLAY_DIFFERS")
    row["classification"][kind] = decision
    _remember_reviewed_classification(reviewed, owner, kind, decision, rt.RUNTIME_PARTIAL_PROFILE.profile_id)
    selected[0]["classifications"].remove(kind)
    selected[0]["readopted_classifications"] = sorted({*selected[0].get("readopted_classifications", ()), kind})


def _readopt_windows_runtime_primaries(root, previous, rows, files, gaps, reviewed):
    from verifier.runtime import package_original_kind_catalog_runtime as catalog

    for owner, (_, _, path) in _WINDOWS_REVIEWED_RUNTIME_PRIMARIES.items():
        selected = [g for g in gaps if g["object_id"] == owner and "VERIFIER" in g["classifications"]]
        if owner not in previous or owner not in rows:
            continue
        paths = {path}
        if (owner == "vstd-repository-admission-reconciler"
                and value_digest(previous[owner]["classification"]["VERIFIER"]) == _RECONCILER_NUMBERED_PRIMARY_TRANSITION[0]
                and all(files.get(name) == digest for name, digest in _RECONCILER_NUMBERED_BINDING_DISPATCH_SOURCES.items())):
            paths = _RECONCILER_NUMBERED_PRIMARY_PATHS
        if (owner == "vstd-repository-admission-reconciler"
                and value_digest(previous[owner]["classification"]["VERIFIER"]) == _ADMISSION_REPAIR_PRIMARY_TRANSITION[0]
                and all(files.get(name) == digest for name, digest in _ADMISSION_REPAIR_SOURCES.items())):
            paths = _ADMISSION_REPAIR_CHANGED_PATHS
        if (owner == "vstd-repository-admission-reconciler"
                and value_digest(previous[owner]["classification"]["VERIFIER"]) == _RELEASE_200_MARKER_LINEAGE_PRIMARY_TRANSITION[0]
                and all(files.get(name) == digest for name, digest in _RELEASE_200_MARKER_LINEAGE_SOURCES.items())):
            paths = _RELEASE_200_MARKER_LINEAGE_CHANGED_PATHS
        if (owner == "vstd-repository-admission-reconciler"
                and value_digest(previous[owner]["classification"]["VERIFIER"]) == _PACKAGE_POLISH_4_ADMISSION_PRIMARY_TRANSITION[0]
                and all(files.get(name) == digest for name, digest in _PACKAGE_POLISH_4_ADMISSION_SOURCES.items())):
            paths = _RELEASE_200_MARKER_LINEAGE_CHANGED_PATHS
        if (owner == "vstd-repository-admission-reconciler"
                and value_digest(previous[owner]["classification"]["VERIFIER"]) == _PACKAGE_TIER4_CLOSURE_ADMISSION_PRIMARY_TRANSITION[0]
                and all(files.get(name) == digest for name, digest in _PACKAGE_TIER4_CLOSURE_ADMISSION_SOURCES.items())):
            paths = _RELEASE_200_MARKER_LINEAGE_CHANGED_PATHS
        if (owner == "vstd-repository-admission-reconciler"
                and value_digest(previous[owner]["classification"]["VERIFIER"]) == _MODEL_HARDWARE_LINUX_ADMISSION_PRIMARY_TRANSITION[0]
                and all(files.get(name) == digest for name, digest in _MODEL_HARDWARE_LINUX_ADMISSION_SOURCES.items())):
            paths = _MODEL_HARDWARE_LINUX_ADMISSION_CHANGED_PATHS
        if (len(selected) != len(paths) or {gap["path"] for gap in selected} != paths
                or any((gap["stage"], gap["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED") for gap in selected)):
            continue
        expected = [{"status": "UNRESOLVED", "evidence": [], "reason":
                     f"Reopened: the semantics of {name} changed after this answer was reviewed, "
                     "so it is not inherited and must be reviewed again."} for name in paths]
        if rows[owner]["classification"]["VERIFIER"] not in expected:
            continue
        owned = {s for s in rows[owner]["surfaces"] if s.startswith("file:")}
        if any(owned.intersection(row["surfaces"]) for ident, row in rows.items() if ident != owner):
            continue
        proven = (_reviewed_normalized_kind_primary(root, previous[owner], rows[owner], rows, files)
                  if owner == "vstd-package-kind-requirements"
                  else _windows_reviewed_runtime_primary(root, previous[owner], rows[owner], files))
        if proven is None:
            continue
        rows[owner]["classification"]["VERIFIER"] = proven
        _remember_reviewed_classification(reviewed, owner, "VERIFIER", proven, catalog.RUNTIME_PARTIAL_PROFILE.profile_id)
        for gap in selected:
            gap["classifications"].remove("VERIFIER")
            gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), "VERIFIER"})


_GRAPH_CONTRACT_VERIFIER_SOURCE_REVIEWS = {
    "sha256:a9e8fce27e417f4bc4bc4c0eff957febcfcf3439a4c4077b4f999f01fdff2d68": (
        "src/verifier/runtime/package_contract_profiles.py",
        "sha256:50dfbf13d326e9e31c5ae2eddb1df92c84a269ac1a5ad1b466063f44f809c5a4",
        "sha256:947e3918d0d4728e67241b7da5b968a3fad3c8f665a97120e3e43030b89b6b75",
    ),
    "sha256:e00830532f3855e9bbb76058a4d8a2a6f3296935cf9091a5f516f6555b823ef8": (
        "src/verifier/runtime/package_contract_coverage.py",
        "sha256:d4847d4f0702605291a34d03cbd0edc41464cd96e4bb01e0b475c896cfe958e8",
        "sha256:b6ebde3b0f40777951ae58cb425f731a24b35a20118225c1dc055718cb78ac64",
    ),
    "sha256:95ff4a7bc9624be6c7fef76cf23be3cbd27b0dbad39ca798cc1aa22cb4341072": (
        "src/verifier/runtime/package_contract_coverage.py",
        "sha256:62720ef8d4b14eb8a20b0a62a2918cb8fe2ed9472ec5dbe3566ba5af9f3d6726",
        "sha256:e00830532f3855e9bbb76058a4d8a2a6f3296935cf9091a5f516f6555b823ef8",
    ),
    "sha256:1af8f86f42821c5cb232fd536e273072ef16f474d6961471b05df1d93f4a9488": (
        "src/verifier/runtime/package_contract_coverage.py",
        "sha256:2f2c462d96d57cce85bd0d7b2aae4a9627a6d5504283323d45f01035bd436cfe",
        "sha256:95ff4a7bc9624be6c7fef76cf23be3cbd27b0dbad39ca798cc1aa22cb4341072",
    ),
    "sha256:f8adca15558b7f44a20e619c7a4964706a36758e517496e70d686cd615e784c8": (
        "src/verifier/runtime/package_contract_coverage.py",
        "sha256:6b664b0fb4f18eda8627f25401c82f69aa8f8a430c7fd98778bdd0bb591d4006",
        "sha256:1af8f86f42821c5cb232fd536e273072ef16f474d6961471b05df1d93f4a9488",
    ),
    "sha256:4cb4b53d720c9fbfb37cd7dfd8b98498b4d3d05fd1a96ed5e8e3ff2121809832": (
        "src/verifier/runtime/package_contract_profiles.py",
        "sha256:1ee85e1457e3fd849dbcf71d8fba450b0a4500a5fb99f9701e3607a0f98a324f",
        "sha256:f5bdd955c307f4db6eaa7803b739c7960d11e610a94e5897a3673a853e3056c0",
    ),
    "sha256:f5bdd955c307f4db6eaa7803b739c7960d11e610a94e5897a3673a853e3056c0": (
        "src/verifier/runtime/package_contract_coverage.py",
        "sha256:56f1026f0c0f6f2ebaa52b2dc88a57aea2d549b14aae7ffef8e750b67fcf82f2",
        "sha256:f8adca15558b7f44a20e619c7a4964706a36758e517496e70d686cd615e784c8",
    ),
}


_GRAPH_CONTRACT_JOINED_SOURCE_REVIEWS = {
    "sha256:85b057706d300bb6b26a8f8aeadeadb5d00badd47926974bb95949d25c02d7d4": (
        {
            "src/verifier/runtime/package_contract_coverage.py": "sha256:c0889df866c9e53b29b97821a8029ce6f40cd31f91bdfb71db7f470c076b52da",
            "src/verifier/runtime/package_contract_profiles.py": "sha256:27a27b57616f633560ef9bb2a0c9ace16cf25f13f74a00623cb76afee5d711a5",
        },
        "sha256:f7a38aa8cb19152a9a2cb83e7ac207ff6007e4e6580a8c69703798f8793039e1",
    ),
    "sha256:28348fcf794e4f70860effdb6faa2418b01a92894a09ea805b34b81eda13e2f8": (
        {"src/verifier/runtime/package_contract_profiles.py": "sha256:f1c3b6cb421066199e554d72e0892603240893b527df628136322429a997006c"},
        "sha256:85b057706d300bb6b26a8f8aeadeadb5d00badd47926974bb95949d25c02d7d4",
    ),
    "sha256:8bffe97c2ef0682187f3630b8cb9ee0193a0c123ccbcd91f2ec7622bc9a92ea2": ({"src/verifier/runtime/package_contract_coverage.py": "sha256:b81983be7cd3e38a156fb4631796b7f5dc9928eafbf7edfa3c05b355d25d9742"}, "sha256:28348fcf794e4f70860effdb6faa2418b01a92894a09ea805b34b81eda13e2f8"),
    "sha256:06880c5a91cda28b3e1ba283d124e9c2107fca15b21596063ba4db50bcc607d6": ({"src/verifier/runtime/package_contract_coverage.py": "sha256:a533250bd24ed1ca91425a29ab9a6c562ed1c3d44b1ef0266ef9ef91d0810fb9"}, "sha256:8bffe97c2ef0682187f3630b8cb9ee0193a0c123ccbcd91f2ec7622bc9a92ea2"),
    "sha256:4331dd3f8fffee9c2cb159f6039f2457bcc6692e12b777c8765f3448396fc31d": ({"src/verifier/runtime/package_contract_coverage.py": "sha256:100e56191f642431c7a10c087fc78a578c7262d59ea179d5d59221f452f06330", "src/verifier/runtime/package_contract_profiles.py": "sha256:3e356c0b5947f35abf4aceeea33a3c80d2283bce2060014dd4f73b25543fc3b7"}, "sha256:06880c5a91cda28b3e1ba283d124e9c2107fca15b21596063ba4db50bcc607d6"),
    "sha256:f53d63385bbfa0a5925004ca1c7528dbd674e2e02109313fe1e8ab67ba9bfac9": ({'src/verifier/runtime/package_contract_coverage.py': 'sha256:db77bc970ce803c7d042585b2df79e0ea073eaaf0f9aff78344389078bd2b62f'}, "sha256:4331dd3f8fffee9c2cb159f6039f2457bcc6692e12b777c8765f3448396fc31d"),
    "sha256:b6ebde3b0f40777951ae58cb425f731a24b35a20118225c1dc055718cb78ac64": (
        {'src/verifier/runtime/package_contract_coverage.py': 'sha256:1dc9d6cb06a886a7eecc1d4576d26814111fe7fffbf4fad86e280605045f40f7', 'src/verifier/runtime/package_contract_profiles.py': 'sha256:a4adc9748baec81f82c5f9564464a6d2f39a163e66102d1b28be77fbb82e30be'},
        "sha256:f53d63385bbfa0a5925004ca1c7528dbd674e2e02109313fe1e8ab67ba9bfac9",
    ),
}


def _selected_graph_contract_verifier_review(decision):
    identity = value_digest(decision)
    joined = _GRAPH_CONTRACT_JOINED_SOURCE_REVIEWS.get(identity)
    if joined is not None:
        return joined
    single = _GRAPH_CONTRACT_VERIFIER_SOURCE_REVIEWS.get(identity)
    if single is None:
        return None
    path, source_digest, decision_digest = single
    return {path: source_digest}, decision_digest


def _reviewed_graph_contract_verifier(root, previous, current, files):
    """Independently reproduce the VERIFIER row for the reviewed field-audit source change."""
    from verifier.runtime import package_original_kind_catalog_runtime as catalog
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = "vstd-package-graph-contract"
    selected = previous["classification"].get("VERIFIER")
    transition = _selected_graph_contract_verifier_review(selected)
    if (previous["object_id"] != owner or current["object_id"] != owner
            or previous["kind"] != current["kind"] or transition is None):
        return None
    source_pins, decision_digest = transition
    reviewed_paths = tuple(ref["path"] for ref in selected["evidence"])
    owned = {surface[5:] for surface in current["surfaces"] if surface.startswith("file:")}
    if (owned != set(reviewed_paths)
            or owned != {surface[5:] for surface in previous["surfaces"] if surface.startswith("file:")}
            or {ref["path"] for ref in selected["evidence"] if files.get(ref["path"]) != ref["sha256"]} != set(source_pins)
            or any(files.get(path) != expected for path, expected in source_pins.items())):
        return None
    seed = {**current, "classification": {}, "obligations": {}}
    decision = apply_original_kind_profile(
        root, {owner: seed}, files, catalog.RUNTIME_PARTIAL_PROFILE, selected_object_ids=(owner,),
    )[owner]["classification"]["VERIFIER"]
    compiled = {**decision, "reason": _compiled_classification_reason(decision["status"], decision["reason"])}
    if value_digest(compiled) != decision_digest or compiled != {
            **selected, "evidence": [{"path": name, "sha256": files[name]} for name in reviewed_paths]}:
        return None
    return compiled


def _readopt_graph_contract_verifier(root, previous, rows, files, gaps, reviewed):
    owner = "vstd-package-graph-contract"
    kind = "VERIFIER"
    transition = _selected_graph_contract_verifier_review(previous.get(owner, {}).get("classification", {}).get(kind))
    if transition is None:
        return
    source_pins, _ = transition
    selected = [gap for gap in gaps if gap["object_id"] == owner and kind in gap["classifications"]]
    if (owner not in previous or owner not in rows or len(selected) != len(source_pins)
            or {gap["path"] for gap in selected} != set(source_pins)
            or any((gap["stage"], gap["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
                   for gap in selected)):
        return
    row = rows[owner]
    markers = [{"status": "UNRESOLVED", "evidence": [],
                "reason": f"Reopened: the semantics of {path} changed after this answer was reviewed, "
                          "so it is not inherited and must be reviewed again."}
               for path in source_pins]
    if row["classification"].get(kind) not in markers or any(
        "file:" + path in other["surfaces"] for namespace in (previous, rows)
        for identifier, other in namespace.items() if identifier != owner
        for path in source_pins
    ):
        return
    decision = _reviewed_graph_contract_verifier(root, previous[owner], row, files)
    if decision is None:
        return
    row["classification"][kind] = decision
    _remember_reviewed_classification(reviewed, owner, kind, decision, "graph contract field-audit source review")
    for gap in selected:
        gap["classifications"].remove(kind)
        gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})


def _readopt_worker_runtime_verifier(root, rows, previous, files, gaps, reviewed):
    """Readopt vstd-package-worker-exchange VERIFIER after exact behavioral re-audit."""
    from verifier.runtime import package_original_kind_catalog_runtime as rt
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = "vstd-package-worker-exchange"
    kind = "VERIFIER"
    path = "src/verifier/runtime/worker_protocol_execution.py"
    selected = [g for g in gaps if g["object_id"] == owner and kind in g["classifications"]]
    if not selected:
        return
    prior, row = previous.get(owner), rows.get(owner)
    if (prior is None or row is None or prior.get("object_id") != owner or row.get("object_id") != owner
            or prior.get("kind") != row.get("kind")):
        raise ValueError("PACKAGE_WORKER_RUNTIME_VERIFIER_OWNER_DIFFERS")
    reviewed_pair = {
        "sha256:4631a23f71c5a2e9d77fc8a53cf2f3d7fde28ea4e4178acb879002211f96048c": (
            "sha256:04628297ab48ce9a9545b2cd1892e8e4a26d46be565d5b52cf32c011b10d2f1f",
            "sha256:e672fb468c36cc2f59af2d0a8ed10a90bd2f7708699ba207f2a85c36ee4e8070",
        ),
        "sha256:7cd51ef51d442786cd8fe0d17b6d6dd591ac276e64a2793fdb2b3df652e529c3": (
            "sha256:7d83b0403603ccaee190379aa58250f3fd3f88691303f07f0ec91ce99ee1cf98",
            "sha256:6240159a4916436ff70edd460ab7d0eb5c3b81168aa3e1b9fad0fa5de65bcaa0",
        ),
    }.get(value_digest(prior["classification"].get(kind)))
    if reviewed_pair is None:
        return
    expected_sha, expected_decision = reviewed_pair
    if (len(selected) != 1 or selected[0].get("path") != path
            or (selected[0].get("stage"), selected[0].get("gap")) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
            or files.get(path) != expected_sha):
        raise ValueError("PACKAGE_WORKER_RUNTIME_VERIFIER_SCOPE_DIFFERS")
    raw = (root / path).read_bytes()
    if bytes_digest(raw) != expected_sha:
        raise ValueError("PACKAGE_WORKER_RUNTIME_VERIFIER_SOURCE_DIFFERS")
    if ("file:" + path not in prior.get("surfaces", ())
            or "file:" + path not in row.get("surfaces", ())
            or any("file:" + path in other.get("surfaces", ())
                   for key, other in (*previous.items(), *rows.items()) if key != owner)):
        raise ValueError("PACKAGE_WORKER_RUNTIME_VERIFIER_OWNERSHIP_DIFFERS")
    marker = {"status": "UNRESOLVED", "evidence": [], "reason":
              f"Reopened: the semantics of {path} changed after this answer was reviewed, "
              "so it is not inherited and must be reviewed again."}
    if row["classification"].get(kind) != marker:
        raise ValueError("PACKAGE_WORKER_RUNTIME_VERIFIER_REOPENING_DIFFERS")
    record = rt._BEHAVIORAL_BY_CELL.get((owner, kind))
    if (record is None or record.path != path or record.sha256 != expected_sha
            or record.anchor not in raw.decode("utf-8")):
        raise ValueError("PACKAGE_WORKER_RUNTIME_VERIFIER_EVIDENCE_DIFFERS")
    decision = apply_original_kind_profile(
        root, {owner: {**row, "classification": {}, "obligations": {}}},
        files, rt.RUNTIME_PARTIAL_PROFILE, selected_object_ids=(owner,),
    )[owner]["classification"][kind]
    if (decision.get("status") != "APPLIES"
            or decision.get("evidence") != [{"path": path, "sha256": expected_sha}]
            or value_digest(decision) != expected_decision):
        raise ValueError("PACKAGE_WORKER_RUNTIME_VERIFIER_REPLAY_DIFFERS")
    row["classification"][kind] = decision
    _remember_reviewed_classification(reviewed, owner, kind, decision, rt.RUNTIME_PARTIAL_PROFILE.profile_id)
    selected[0]["classifications"].remove(kind)
    selected[0]["readopted_classifications"] = sorted({*selected[0].get("readopted_classifications", ()), kind})


def _readopt_sim_measurement_sources(root, previous, rows, files, gaps, reviewed):
    """Renew the two existing resource roles against their original source review."""
    owner = "vstd-sim-resource-measurement"
    roles = ("MEASUREMENT", "SENSOR")
    affected = [g for g in gaps if g["object_id"] == owner and set(roles).intersection(g["classifications"])]
    if not affected:
        return
    prior, row = previous[owner], rows[owner]
    keys = sorted(k for k in prior["obligations"] if k.startswith(("MEASUREMENT-", "SENSOR-")))

    def projection(value):
        return value_digest([[value["classification"][k] for k in roles],
                             {k: value["obligations"][k] for k in keys}])

    if projection(prior) != "sha256:63e7a14daaaad9ddd00c221fbdbbc9edd6abac43d987b6a8edc8c7c6002a55ce":
        return
    paths = {ref["path"] for ref in prior["classification"]["MEASUREMENT"]["evidence"]}
    if ({g["path"] for g in affected} != paths or len(affected) != len(paths)
            or any(g["stage"] != "source_semantics" or g["gap"] != "SOURCE_SEMANTICS_CHANGED"
                   or not set(roles).issubset(g["classifications"]) or not set(keys).issubset(g["obligations"])
                   for g in affected)
            or projection(row) != "sha256:9839951675293d0c66936258e6c87e25286495d1e180d8f07ae3bc3047f80285"):
        return
    family = package_semantic_review_records
    if package_semantic_review_operations._owned_file_paths(row) != set(family.review_document()[owner]["owned_paths"]):
        return
    decisions, bindings = {}, {}
    for kind in roles:
        selected = _canonical_review_selection(root, {**row, "classification": {}, "obligations": {}},
                                               files, family, kind, "PACKAGE_SIM_MEASUREMENT", refresh_reviewed=True)
        decision = selected["decision"]
        if (value_digest(decision["evidence"]) != "sha256:852fdab5e4a41f264374771108fcc976709fbf7a31a37857a6a65b29c5765fe8"
                or prior["classification"][kind] != {**decision, "evidence": prior["classification"][kind]["evidence"]}):
            return
        decisions[kind] = decision
        for key, binding in selected["bindings"].items():
            current = {**binding, "reason": decision["reason"] + _PACKAGE_REVIEW_OBLIGATION_SUFFIXES[family]}
            if prior["obligations"][key] != {**current, "evidence": prior["classification"][kind]["evidence"]}:
                return
            bindings[key] = current
    if set(bindings) != set(keys):
        return
    row["classification"].update(decisions)
    row["obligations"].update(bindings)
    for kind, decision in decisions.items():
        _remember_reviewed_classification(reviewed, owner, kind, decision, "simulation measurement source review")
    for gap in affected:
        for field, renewed in (("classifications", roles), ("obligations", keys)):
            gap[field] = sorted(set(gap[field]).difference(renewed))
            gap["readopted_" + field] = sorted(set(gap.get("readopted_" + field, ())).union(renewed))


def _readopt_controller_source_roles(root, rows, previous, files, gaps, reviewed):
    from verifier.runtime import package_semantic_review_admission as admission
    from verifier.runtime import package_semantic_review_polish as polish

    plans = []
    for owner, (roles, reviewed_transitions) in _REVIEWED_CONTROLLER_SOURCE_TRANSITIONS.items():
        affected = [g for g in gaps if g["object_id"] == owner and set(roles).intersection(g["classifications"])]
        if not affected:
            continue
        if owner == "vstd-package-polish-controller":
            review = polish._REVIEWS[owner]
            definitions = polish._declarations(review)
        else:
            review = admission._verified_reviews(admission._read_sources(root))[owner]
            definitions = admission._shared._declarations(review)
        prior, row = previous[owner], rows[owner]
        paths = set(review.owned_paths)
        if (any(obj.get("object_id") != owner or obj.get("kind") != review.primary_kind
                or {s[5:] for s in obj["surfaces"] if s.startswith("file:")} != paths for obj in (prior, row))
                or any("file:" + p in other["surfaces"] for oid, other in rows.items() if oid != owner for p in paths)):
            raise ValueError("PACKAGE_CONTROLLER_SOURCE_OWNER_DIFFERS:" + owner)
        refs = polish._current_evidence(root, review.owned_paths, files, object_id=owner)
        by_path = {r["path"]: r for r in refs}
        for kind in roles:
            selected = [g for g in affected if kind in g["classifications"]]
            if not selected:
                continue
            old = prior["classification"][kind]
            if owner == "vstd-package-polish-controller":
                decision = dict(status=polish._basis(review, kind), reason=polish._classification_reason(review, kind),
                                evidence=[by_path[p] for p in review.role_paths[kind]])
                rationale = polish._obligation_reason(review, kind)
            else:
                decision = admission._explicit_decision(owner, review, kind, by_path)
                rationale = admission._obligation_reason(owner, review, kind)
            if (value_digest(old["evidence"]), _controller_review_inventory(
                    root, files, decision["evidence"])) not in reviewed_transitions:
                continue
            if (decision["status"] != "APPLIES" or old != {**decision, "reason": _compiled_classification_reason(
                    decision["status"], decision["reason"]), "evidence": old["evidence"]}):
                raise ValueError("PACKAGE_CONTROLLER_PRIOR_ROLE_DIFFERS:" + owner + ":" + kind)
            changed = {r["path"] for r in old["evidence"] if files.get(r["path"]) != r["sha256"]}
            markers = [{"status": "UNRESOLVED", "evidence": [], "reason":
                        f"Reopened: the semantics of {p} changed after this answer was reviewed, "
                        "so it is not inherited and must be reviewed again."} for p in changed]
            if (not changed or {g["path"] for g in selected} != changed
                    or any((g["stage"], g["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED") for g in selected)
                    or row["classification"].get(kind) not in markers):
                raise ValueError("PACKAGE_CONTROLLER_ROLE_REOPENING_DIFFERS:" + owner + ":" + kind)
            names = {name for name in definitions if name.startswith(kind + "-")}
            if (not names or any({n for n in obj["obligations"] if n.startswith(kind + "-")} != names
                                 for obj in (prior, row))):
                raise ValueError("PACKAGE_CONTROLLER_DECLARATION_DENOMINATOR_DIFFERS:" + owner)
            bindings = {}
            for name in names:
                old_binding = {"reason": rationale, "declaration": definitions[name], "evidence": old["evidence"]}
                blank = {"reason": "", "declaration": dict.fromkeys(definitions[name], ""), "evidence": []}
                if (prior["obligations"][name] != old_binding or row["obligations"][name] != blank
                        or not any(name in gap["obligations"] for gap in selected)):
                    raise ValueError("PACKAGE_CONTROLLER_DECLARATION_REOPENING_DIFFERS:" + owner + ":" + name)
                bindings[name] = {**old_binding, "evidence": decision["evidence"]}
            plans.append((row, owner, kind, decision, bindings, selected))
    for row, owner, kind, decision, bindings, selected in plans:
        row["classification"][kind] = decision
        row["obligations"].update(deepcopy(bindings))
        _remember_reviewed_classification(reviewed, owner, kind, decision, "controller source review")
        for gap in selected:
            gap["classifications"].remove(kind)
            gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})
            renewed = set(gap["obligations"]).intersection(bindings)
            gap["obligations"] = sorted(set(gap["obligations"]) - renewed)
            gap["readopted_obligations"] = sorted(set(gap.get("readopted_obligations", ())) | renewed)


def _readopt_semantic_review_policy_primary(root, rows, previous, files, gaps, reviewed):
    """Reproduce the exact primary using the enrolled controller-source review."""
    from verifier.runtime import package_original_kind_catalog_runtime as catalog
    from verifier.runtime import package_semantic_review_polish as polish
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = "vstd-package-semantic-review-policy"
    prior, row = previous.get(owner), rows.get(owner)
    if prior is None or row is None:
        return
    old = prior["classification"].get("VERIFIER")
    policy = prior["classification"].get("POLICY")
    if (value_digest(old) not in ("sha256:038eef350878521701a2ff486143073a17f97766af7ac2d3b69e8ddde44e2a17",
            "sha256:449b489bc05f7d556b5c5ff50aab02be4a531f9aeb9e7bc332eb5433cc10a033",
            "sha256:cdf4fc4b4944233414a695cdfb2032c6bb798ca9f2fc59b7f39824b8507a4f92",
            "sha256:e8ccb0673a8c8dcde37562059d7a3ec4d84bb552c595cf1ca91484d3ace83580",
            "sha256:b441c7a5a573827eca07199003d189da36065676e5dbfbc650402b501324502d",
            "sha256:aa1fd85c3ace2027501d1d696f93c278b2fa9a4c9cc6f1e83494b59fd185e034",
            "sha256:c9e6993dd215ffbd4f6ebf22fe4ca5016f648b351237cd6f03c2ffb1d0c51900",
            "sha256:7134886acd2ba60dce982d54b8ff6b4d47c6740978a25227c1d7719d8bed2de9",
            "sha256:71c83299a3125f3f2c6daadc256ada28b1c44e673afbca5b6fcdfb05aad0fbdd",
            "sha256:0f6c35856d76d768e39e82ae2f7c87e2ae9f57d021fca7bc2c81be245727bec9",
            "sha256:1969968b95d33c4371130eab06e52a1d356904f0896726f565d9d3d1cbae5584",
            "sha256:9c7058c304bc0c251d07f8938250197f60b99f45959f7018c95cdc96f9597718",
            "sha256:8a945428e6bef61bcb51d0caff44113e5766ba9a1ff8795f8ab0e555d56853d3")
            or not isinstance(policy, dict) or old.get("evidence") != policy.get("evidence")):
        return
    paths = tuple(ref["path"] for ref in old["evidence"])
    owned = {surface[5:] for surface in row["surfaces"] if surface.startswith("file:")}
    prior_owned = {surface[5:] for surface in prior["surfaces"] if surface.startswith("file:")}
    if (row.get("kind") != "VERIFIER" or prior.get("kind") != "VERIFIER"
            or owned != prior_owned or owned != set(paths)
            or any("file:" + path in other["surfaces"] for key, other in rows.items()
                   if key != owner for path in paths)):
        return
    changed = {ref["path"] for ref in old["evidence"] if files.get(ref["path"]) != ref["sha256"]}
    expected_sets = (
        {"src/verifier/runtime/package_original_kind_catalog.py",
         "src/verifier/runtime/package_original_kind_catalog_repository_assets.py",
         "src/verifier/runtime/package_original_kind_catalog_scripts_examples.py"},
        {"src/verifier/runtime/package_original_kind_catalog.py",
         "src/verifier/runtime/package_original_kind_catalog_domains.py",
         "src/verifier/runtime/package_original_kind_catalog_experiments_hardware.py",
         "src/verifier/runtime/package_original_kind_catalog_repository_assets.py",
         "src/verifier/runtime/package_original_kind_catalog_runtime.py",
         "src/verifier/runtime/package_original_kind_catalog_scripts_examples.py",
         "src/verifier/runtime/package_semantic_review_records.py"},
    )
    selected = [gap for gap in gaps if gap["object_id"] == owner and "VERIFIER" in gap["classifications"]]
    markers = [{"status": "UNRESOLVED", "evidence": [], "reason":
                f"Reopened: the semantics of {path} changed after this answer was reviewed, "
                "so it is not inherited and must be reviewed again."} for path in changed]
    if row["classification"].get("VERIFIER") not in markers:
        # VERIFIER was already readopted generically; restore only POLICY.
        policy_selected = [gap for gap in gaps if gap["object_id"] == owner and "POLICY" in gap["classifications"]]
        if (changed not in expected_sets or len(policy_selected) != len(changed)
                or {gap["path"] for gap in policy_selected} != changed
                or any((gap["stage"], gap["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED") for gap in policy_selected)
                or row["classification"].get("POLICY") not in markers):
            return
        evidence = polish._current_evidence(root, paths, files, object_id=owner)
        from verifier.runtime import package_semantic_review_admission as admission_review

        expected_policy_reason = _compiled_classification_reason(
            "APPLIES",
            admission_review._reason(owner, admission_review._REVIEWS[owner], "POLICY"),
        )
        if policy.get("status") != "APPLIES" or policy.get("reason") != expected_policy_reason:
            return
        restored_policy = {**policy, "evidence": evidence}
        row["classification"]["POLICY"] = restored_policy
        _remember_reviewed_classification(reviewed, owner, "POLICY", restored_policy, "package semantic-review admission")
        restored_obligations = set()
        for name, binding in list(row["obligations"].items()):
            prior_ob = prior["obligations"].get(name)
            if (name.startswith("POLICY-") and isinstance(binding, dict)
                    and isinstance(prior_ob, dict) and "evidence" in prior_ob):
                row["obligations"][name] = {**prior_ob, "evidence": evidence}
                restored_obligations.add(name)
        for gap in policy_selected:
            gap["classifications"].remove("POLICY")
            gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), "POLICY"})
            renewed = set(gap["obligations"]).intersection(restored_obligations)
            gap["obligations"] = sorted(set(gap["obligations"]) - renewed)
            gap["readopted_obligations"] = sorted(set(gap.get("readopted_obligations", ())) | renewed)
        return
    if (changed not in expected_sets or len(selected) != len(changed)
            or {gap["path"] for gap in selected} != changed
            or any((gap["stage"], gap["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED") for gap in selected)):
        return
    evidence = polish._current_evidence(root, paths, files, object_id=owner)
    enrollment = _REVIEWED_CONTROLLER_SOURCE_TRANSITIONS[owner][1]
    normalized = _controller_review_inventory(root, files, evidence)
    if (value_digest(policy["evidence"]), normalized) not in enrollment:
        return
    seed = {**row, "classification": {}, "obligations": {}}
    decision = apply_original_kind_profile(root, {owner: seed}, files, catalog.RUNTIME_PARTIAL_PROFILE,
                                           selected_object_ids=(owner,))[owner]["classification"]["VERIFIER"]
    compiled = {**decision, "reason": _compiled_classification_reason(decision["status"], decision["reason"])}
    if compiled != {**old, "evidence": evidence}:
        return
    closing = polish._current_evidence(root, paths, files, object_id=owner)
    if closing != evidence or _controller_review_inventory(root, files, closing) != normalized:
        raise ValueError("PACKAGE_SEMANTIC_REVIEW_PRIMARY_SOURCE_MOVED")
    row["classification"]["VERIFIER"] = compiled
    _remember_reviewed_classification(reviewed, owner, "VERIFIER", compiled, catalog.RUNTIME_PARTIAL_PROFILE.profile_id)
    for gap in selected:
        gap["classifications"].remove("VERIFIER")
        gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), "VERIFIER"})
    # The POLICY specialization shares the VERIFIER evidence denominator and
    # its authored reason is reproduced by the admission review; restore it
    # under the same current evidence once the producer reason matches.
    from verifier.runtime import package_semantic_review_admission as admission_review

    expected_policy_reason = _compiled_classification_reason(
        "APPLIES",
        admission_review._reason(owner, admission_review._REVIEWS[owner], "POLICY"),
    )
    if policy.get("status") == "APPLIES" and policy.get("reason") == expected_policy_reason:
        restored_policy = {**policy, "evidence": evidence}
        row["classification"]["POLICY"] = restored_policy
        _remember_reviewed_classification(reviewed, owner, "POLICY", restored_policy, "package semantic-review admission")
        for name, binding in list(row["obligations"].items()):
            if name.startswith("POLICY-") and isinstance(binding, dict) and "evidence" in binding:
                row["obligations"][name] = {**binding, "evidence": evidence}
        for gap in selected:
            if "POLICY" in gap["classifications"]:
                gap["classifications"].remove("POLICY")
                gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), "POLICY"})


def _readopt_test_and_materializer_classifications(root, rows, previous, files, gaps, reviewed):
    from verifier.runtime import package_original_kind_catalog_tests_normative as tests_catalog
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    plans = []
    script_reopenings = {
        "vstd-self-polish-case-materializer": _CASE_MATERIALIZER_REOPENINGS,
        "vstd-self-polish-native-case-corpus": _CASE_CORPUS_REOPENINGS,
    }
    roles = [(owner, "VERIFIER") for owner in sorted(_TEST_VERIFIER_REOPENINGS.keys() | _TRANSACTION_TEST_VERIFIER_SOURCES.keys() | _DOT_TEST_VERIFIER_SOURCES.keys())]
    roles.append(("vstd-package-self-polish-assets", "VERIFIER"))
    roles.append(("vstd-test-fixture-harness", "HARNESS"))
    roles.append(("vstd-test-owner-source-review-corpus", "DATA"))
    for script_owner, table in script_reopenings.items():
        roles.extend((script_owner, kind) for kind in table)
    for owner, kind in roles:
        selected = [g for g in gaps if g["object_id"] == owner and kind in g["classifications"]]
        if not selected:
            continue
        row = rows[owner]
        old = previous[owner]["classification"][kind]
        if owner not in script_reopenings:
            successors = _reviewed_test_primary_sources(owner, kind, value_digest(old), {gap["path"] for gap in selected})
            if successors is None:
                continue
        else:
            pairs = [script_reopenings[owner][kind]]
            if owner == "vstd-self-polish-case-materializer":
                pairs.append(_CASE_MATERIALIZER_REFERENCE_RUNTIME_SUCCESSORS[kind])
            if owner == "vstd-self-polish-native-case-corpus" and kind in _CASE_CORPUS_LINUX_BACKEND_SUCCESSORS:
                pairs.append(_CASE_CORPUS_LINUX_BACKEND_SUCCESSORS[kind])
            successors = next((after for before, after in pairs if value_digest(old) == before), None)
            if successors is None:
                continue
        changed = {r["path"] for r in old["evidence"] if files.get(r["path"]) != r["sha256"]}
        # This reviewed emulator test changed only a comment and line endings, so
        # it changes physical owner evidence without reopening a semantic gap.
        companion = "tests/test_package_emulator_control_execution.py"
        if (owner == "vstd-test-runtime-execution-regressions" and kind == "VERIFIER"
                and value_digest(old) == "sha256:ac7049f53a06d159723944840b775ba3161cbd8a14db0e5053b0939571d9fe14"
                and set(successors) == {"tests/test_delegated_worker_exchange.py", "tests/test_package_ledger_execution.py"}
                and changed == set(successors) | {companion}
                and files.get(companion) in (
                    "sha256:73cee16e7379c7c75105672dd79239be079eccdf8d7ae762989b5f26bb08c090",
                    "sha256:d69cbc79f7b03fc1425cdb8c4fd21dafb93d71e29b5c1088ef499fe76b042209",
                )
                and bytes_digest((root / companion).read_bytes()) == files[companion]):
            changed = changed - {companion}
        if (changed != {g["path"] for g in selected}
                or any((g["stage"], g["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED") for g in selected)):
            continue
        marks = [{"status": "UNRESOLVED", "evidence": [], "reason": f"Reopened: the semantics of {p} changed "
                  "after this answer was reviewed, so it is not inherited and must be reviewed again."} for p in changed]
        if row["classification"][kind] not in marks:
            continue
        paths = {s[5:] for s in row["surfaces"] if s.startswith("file:")}
        if (row["object_id"] != owner or previous[owner]["object_id"] != owner or row["kind"] != previous[owner]["kind"]
                or paths != {s[5:] for s in previous[owner]["surfaces"] if s.startswith("file:")}
                or any("file:" + p in other["surfaces"] for p in paths for oid, other in rows.items() if oid != owner)):
            raise ValueError("PACKAGE_TEST_OR_MATERIALIZER_REVIEW_OWNER_DIFFERS:" + owner)
        if owner not in script_reopenings:
            if paths != {r["path"] for r in old["evidence"]} or changed != set(successors):
                continue
            for p in changed:
                raw = (root / p).read_bytes()
                if bytes_digest(raw) != files[p] or _test_role_source_identity(p, raw) != successors[p]:
                    break
            else:
                profile = tests_catalog.PARTIAL_PROFILE
                decision = apply_original_kind_profile(root, {owner: row}, files, profile,
                    selected_object_ids=(owner,))[owner]["classification"][kind]
                if (decision == {**old, "evidence": [{"path": r["path"], "sha256": files[r["path"]]} for r in old["evidence"]]}
                        and decision["status"] == "APPLIES"):
                    plans.append((owner, kind, decision, selected, profile.profile_id))
        else:
            review = package_semantic_review_scripts._REVIEWS[owner]
            if paths != set(review.owned_paths) or row["kind"] != review.primary_kind:
                raise ValueError("PACKAGE_MATERIALIZER_REVIEW_PATHS_DIFFER")
            evidence = package_semantic_review_scripts._current_evidence(root, review.owned_paths, files, object_id=owner)
            decision = package_semantic_review_scripts._explicit_decision(review, kind, {r["path"]: r for r in evidence})
            if value_digest(decision) == successors and decision["status"] == "APPLIES":
                plans.append((owner, kind, decision, selected, "materializer script review"))
    for owner, kind, decision, selected, producer in plans:
        rows[owner]["classification"][kind] = decision
        _remember_reviewed_classification(reviewed, owner, kind, decision, producer)
        for gap in selected:
            gap["classifications"].remove(kind)
            gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})


def _review_coordinator_receipt_and_verifier(root: Path, rows: dict, files: dict,
                                            reviewed: dict | None) -> None:
    owner = "vstd-transaction-execution-coordinator"
    path = "src/verifier/runtime/transaction_execution.py"
    digest = "sha256:ee9ebc685723812e17cedcc62383df60e60af7bab8efe66422edc7cb5ee147d1"
    row = rows.get(owner)
    if row is None:
        return
    reopened = {"status": "UNRESOLVED", "reason": (
        f"Reopened: the semantics of {path} changed after this answer was reviewed, "
        "so it is not inherited and must be reviewed again."), "evidence": []}
    reasons = {
        "RECEIPT": "Coordinator._receipt issues canonical digest-bound local transaction receipts "
                   "with request, disposition and journal evidence. External settlement is not established.",
        "VERIFIER": "verify_receipt checks canonical receipt integrity; check_observations checks "
                    "source-bound local transaction observations against the selected coordinate. "
                    "Receipt authorship and external authority are outside this review.",
    }
    selected = [kind for kind in reasons if row["classification"].get(kind) == reopened]
    if not selected:
        return
    primary, _, expected_primary, paths = _REVIEWED_PRIMARY_TRANSITIONS[owner]
    if (row.get("object_id") != owner or row["kind"] != primary
            or value_digest(row["classification"].get(primary)) != expected_primary
            or paths != (path,) or sorted(s for s in row["surfaces"] if s.startswith("file:")) != ["file:" + path]
            or any("file:" + path in other["surfaces"] for key, other in rows.items() if key != owner)):
        raise ValueError("PACKAGE_COORDINATOR_RECEIPT_VERIFIER_OWNER_DIFFERS")
    evidence = package_semantic_review_operations._current_evidence(root, paths, files, object_id=owner)
    if evidence != [{"path": path, "sha256": digest}]:
        raise ValueError("PACKAGE_COORDINATOR_RECEIPT_VERIFIER_SOURCE_DIFFERS")
    for kind in selected:
        decision = {"status": "APPLIES", "reason": reasons[kind], "evidence": deepcopy(evidence)}
        row["classification"][kind] = decision
        _remember_reviewed_classification(reviewed, owner, kind, decision, "local transaction coordinator")


def _readopt_ledger_and_coordinator_roles(root: Path, rows: dict, files: dict, gaps: list[dict]) -> None:
    """Replay previously opened declarations only on the exact reviewed primary source cohort."""
    for owner, module, kinds in (
        ("vstd-invocation-ledger", package_namespace_review, ("TRANSACTION", "PROTOCOL", "POLICY")),
        ("vstd-transaction-execution-coordinator", package_semantic_review_operations, ("PROTOCOL", "POLICY")),
    ):
        row = rows.get(owner)
        if row is None:
            continue
        review = module._REVIEWS[owner]
        primary, _, successor, changed = _REVIEWED_PRIMARY_TRANSITIONS[owner]
        selected = []
        for kind in kinds:
            changed_basis = sorted(set(changed).intersection(review.role_paths[kind]))
            if not changed_basis:
                continue
            reopened = {"status": "UNRESOLVED", "reason": (
                f"Reopened: the semantics of {changed_basis[0]} changed after this answer was reviewed, "
                "so it is not inherited and must be reviewed again."), "evidence": []}
            if row["classification"].get(kind) == reopened:
                selected.append(kind)
        if not selected or value_digest(row["classification"].get(primary)) != successor:
            continue
        paths = review.owned_paths
        if (row["kind"] != primary or set(paths) != {s[5:] for s in row["surfaces"] if s.startswith("file:")}
                or any("file:" + path in other["surfaces"] for path in paths
                       for other_id, other in rows.items() if other_id != owner)):
            raise ValueError("PACKAGE_MIGRATION_REOPENED_ROLE_OWNER_DIFFERS:" + owner)
        evidence = module._current_evidence(root, paths, files, object_id=owner)
        refs = {ref["path"]: ref for ref in evidence}
        if value_digest(module._explicit_decision(review, primary, refs)) != successor:
            continue
        if module is package_namespace_review:
            module._require_dependency_evidence(root, review, files, object_id=owner)
            declarations, basis = review.declarations, review
        else:
            declarations, basis = module._declarations(review), review.profile
        decisions = {kind: module._explicit_decision(review, kind, refs) for kind in selected}
        bindings = {}
        for name, declaration in declarations.items():
            kind = name.split("-", 1)[0]
            if kind not in decisions:
                continue
            blank = {"reason": "", "declaration": dict.fromkeys(declaration, ""), "evidence": []}
            binding = {"reason": module._obligation_reason(basis, kind), "declaration": dict(declaration),
                       "evidence": deepcopy(decisions[kind]["evidence"])}
            if row["obligations"].get(name) not in (blank, binding):
                raise ValueError("PACKAGE_MIGRATION_REOPENED_DECLARATION_DIFFERS:" + owner + ":" + name)
            bindings[name] = binding
        if module._current_evidence(root, paths, files, object_id=owner) != evidence:
            raise ValueError("PACKAGE_MIGRATION_REOPENED_ROLE_SOURCE_DIFFERS:" + owner)
        row["classification"].update(decisions)
        row["obligations"].update(bindings)
        for gap in gaps:
            if (gap["object_id"] != owner or gap["path"] not in changed or gap["stage"] != "source_semantics"
                    or gap["gap"] != "SOURCE_SEMANTICS_CHANGED"):
                continue
            for field, adopted in (("classifications", decisions), ("obligations", bindings)):
                covered = set(gap[field]).intersection(adopted)
                if covered:
                    gap[field] = sorted(set(gap[field]) - covered)
                    key = "readopted_" + field
                    gap[key] = sorted(set(gap.get(key, ())) | covered)


def _select_commissioned_fixture_recovery(root, namespace, rows, files):
    from verifier.runtime import fixture_corpus_execution as module
    from verifier.runtime.package_source_profile_carry import _read_review_regular

    if module.OWNER not in rows:
        return
    historical = module.owned_records()
    expected = dict(historical)
    normalized = "sha256:050f11544d8b554b2b38004c7e45495089ce0014b8ae2336af428bfeefa5dd2f"
    if files.get(module.IMPLEMENTATION) == normalized:
        expected[module.IMPLEMENTATION] = normalized
    row = rows[module.OWNER]
    if row.get("kind") != "DATA" or {s[5:] for s in row["surfaces"] if s.startswith("file:")} != set(expected):
        raise ValueError("PACKAGE_FIXTURE_RECOVERY_SCOPE_DIFFERS")
    for relative, digest in expected.items():
        _require_unique_semantic_execution_owner(relative, module.OWNER, rows)
        if files.get(relative) != digest or bytes_digest(_read_review_regular(
                root / relative, root=root, limit=2*1024*1024)) != digest:
            raise ValueError("PACKAGE_FIXTURE_RECOVERY_SOURCE_DIFFERS")
    selection = {"object_id": module.OWNER, "mechanism": module.ADAPTER,
                 "reason": "Select the four historical records for an independently commissioned, bounded private registry recovery.",
                 "evidence": [{"path": path, "sha256": digest} for path, digest in sorted(expected.items())]}
    checks = namespace.setdefault("execution_checks", [])
    old_selection = {**selection, "evidence": [{"path": path, "sha256": pin} for path, pin in sorted(historical.items())]}
    prior = [item for item in checks if item.get("object_id") == module.OWNER and item.get("mechanism") == module.ADAPTER]
    _upsert_execution_check(checks, selection, refresh_reviewed=expected != historical and prior == [old_selection])


def _select_retained_typed_requests(root, namespace, rows, files):
    from verifier.runtime import retained_request_execution as archive

    if archive.OWNER not in rows:
        return
    pairs = archive._enrolled_pairs()
    row = _require_unique_semantic_execution_owner(archive.IMPLEMENTATION, archive.OWNER, rows)
    if {s[5:] for s in row["surfaces"] if s.startswith("file:")} != {p for p, _, _, _ in pairs}:
        raise ValueError("PACKAGE_RETAINED_REQUEST_EXECUTION_SCOPE_DIFFERS")
    for p, ph, c, ch in pairs:
        if any(files.get(path) != pin or bytes_digest((root / path).read_bytes()) != pin
               for path, pin in ((p, ph), (c, ch))):
            raise ValueError("PACKAGE_RETAINED_REQUEST_EXECUTION_SOURCE_DIFFERS")
    check = {"object_id": archive.OWNER, "mechanism": archive.ADAPTER,
             "reason": "Recheck the 56 source-bound messages against independently selected requests and replay after evidence refusal.",
             "evidence": [{"path": p, "sha256": ph} for p, ph, _, _ in pairs]}
    _upsert_execution_check(namespace.setdefault("execution_checks", []), check, refresh_reviewed=False)


def _select_reviewed_coordinator_authority(root, namespace, rows, files):
    from verifier.runtime import transaction_authority_execution as authority

    owner = "vstd-transaction-execution-coordinator"
    if owner not in rows:
        return
    row = _require_unique_semantic_execution_owner(authority.IMPLEMENTATION, owner, rows)
    source = bytes_digest((root / authority.IMPLEMENTATION).read_bytes())
    expected = "sha256:ee9ebc685723812e17cedcc62383df60e60af7bab8efe66422edc7cb5ee147d1"
    binding = row["obligations"].get("TRANSACTION-0.1-effects-and-authority", {})
    if (row.get("object_id") != owner or row.get("kind") != "TRANSACTION"
            or files.get(authority.IMPLEMENTATION) != source or source != expected
            or binding.get("declaration", {}).get("authorization") != authority.DECLARED_AUTHORIZATION):
        raise ValueError("PACKAGE_COORDINATOR_AUTHORIZATION_SELECTION_DIFFERS")
    selection = {"object_id": owner, "mechanism": authority.ADAPTER,
                 "reason": "The coordinator admits a named in-process authorizer's tag over the canonical request body.",
                 "evidence": [{"path": authority.IMPLEMENTATION, "sha256": source}]}
    _upsert_execution_check(namespace.setdefault("execution_checks", []), selection, refresh_reviewed=False)


def _refresh_reviewed_ledger_execution(root: Path, namespace: dict, rows: dict, files: dict) -> None:
    """Rebind the selected worker only across its reviewed five-source LEDGER transition."""
    from verifier.runtime import local_ledger_execution as execution

    owner = "vstd-invocation-ledger"
    path = execution.IMPLEMENTATION
    for check in namespace.get("execution_checks", []):
        if check.get("object_id") != owner or check.get("mechanism") != execution.ADAPTER:
            continue
        evidence = [{"path": path, "sha256": files.get(path)}]
        if check.get("evidence") == evidence:
            continue
        if value_digest(check) != "sha256:f1b9827cbc47ffec88e66863cf4c58679026a6c55a9db3bcc86a9db5b8f83eb2":
            raise ValueError("PACKAGE_MIGRATION_LEDGER_EXECUTION_PREDECESSOR_DIFFERS")
        paths = package_namespace_review._REVIEWS[owner].owned_paths
        current = _produce_reviewed_primary(root, rows, files, owner, "LEDGER", paths)
        installed = Path(execution.__file__).with_name("polish_invocation_ledger.py")
        if (value_digest(current) != _REVIEWED_PRIMARY_TRANSITIONS[owner][2]
                or evidence[0] not in current["evidence"]
                or bytes_digest(installed.read_bytes()) != files[path]):
            raise ValueError("PACKAGE_MIGRATION_LEDGER_EXECUTION_SOURCE_DIFFERS")
        check["evidence"] = evidence


def _rehome_execution_checks(
    namespace: dict,
    rows: dict[str, dict],
    semantic_owners: dict[str, str],
) -> None:
    """Move a retained selection only with an exact implementation binding.

    Source ownership changed, not the selected mechanism or its evidence.  The
    retained record therefore keeps every field byte-for-byte except the object
    identifier needed to follow the uniquely owned implementation surface.
    """
    from verifier.runtime import package_execution

    seen: set[tuple[str, str]] = set()
    for check in namespace.get("execution_checks", []):
        if (
            type(check) is not dict
            or type(check.get("object_id")) is not str
            or type(check.get("mechanism")) is not str
        ):
            raise ValueError("PACKAGE_MIGRATION_EXECUTION_SELECTION_INVALID")
        if check["object_id"] not in rows:
            raise ValueError("PACKAGE_MIGRATION_EXECUTION_OBJECT_INVALID")
        try:
            implementation = package_execution.implementation(check["mechanism"])
        except ValueError as exc:
            raise ValueError(
                "PACKAGE_MIGRATION_EXECUTION_SELECTION_INVALID"
            ) from exc
        owner = semantic_owners.get(implementation)
        if owner is not None:
            _require_unique_semantic_execution_owner(implementation, owner, rows)
            evidence = check.get("evidence")
            selected_references = (
                [
                    reference
                    for reference in evidence
                    if type(reference) is dict
                    and reference.get("path") == implementation
                ]
                if type(evidence) is list
                else []
            )
            if len(selected_references) != 1:
                raise ValueError(
                    "PACKAGE_MIGRATION_EXECUTION_EVIDENCE_DOES_NOT_BIND_IMPLEMENTATION"
                )
            check["object_id"] = owner
        key = check["object_id"], check["mechanism"]
        if key in seen:
            raise ValueError(
                "PACKAGE_MIGRATION_EXECUTION_SEMANTIC_OWNER_CONFLICT"
            )
        seen.add(key)


def _execution_owner_row(
    rows: dict[str, dict],
    semantic_owners: dict[str, str],
    *,
    semantic_active: bool,
    mechanism: str,
    fallback_owner: str,
) -> dict:
    """Select the exact source owner for a newly requested execution check."""
    if not semantic_active:
        return rows[fallback_owner]
    from verifier.runtime import package_execution

    implementation = package_execution.implementation(mechanism)
    owner = semantic_owners.get(implementation, fallback_owner)
    return _require_unique_semantic_execution_owner(implementation, owner, rows)


def _validate_core_ownership_denominator(files: set[str]) -> None:
    """Refuse an unreviewed addition or removal under the real core package."""
    actual = {path for path in files if path.startswith("src/verifier/core/")}
    # Synthetic migration tests can select only the separately reviewed HARNESS
    # subset. Presence of any VERIFIER-core member activates the exact census.
    if not actual.intersection(_CORE_SEMANTIC_PATHS):
        return
    expected = (
        set(_VERIFIER_CORE_PATHS)
        | {path for path in _HARNESS_PATHS if path.startswith("src/verifier/core/")}
        | set(_CORE_SEMANTIC_PATHS)
    )
    if actual != expected:
        raise ValueError("PACKAGE_MIGRATION_CORE_OWNERSHIP_DENOMINATOR_DIFFERS")


def _validate_harness_language_ownership_denominator(files: set[str]) -> None:
    """Refuse an incomplete or widened installed language-worker boundary."""
    actual = {
        path for path in files if path.startswith("extensions/languages/")
    }
    # Synthetic migrations that do not install this optional extension do not
    # activate its denominator.  Once any member is present, all and only the
    # reviewed package files are required.
    if actual and actual != set(_HARNESS_LANGUAGE_PATHS):
        raise ValueError(
            "PACKAGE_MIGRATION_HARNESS_LANGUAGE_OWNERSHIP_DENOMINATOR_DIFFERS"
        )


def _refreshed_representation_updates(
    document: dict,
    retained: dict,
    rows: dict[str, dict],
    registry: dict,
    files: dict[str, str],
    *,
    select_harness_launch_profile: bool,
) -> list[dict]:
    """Refresh every selected current representation at current exact bytes.

    Version 4 retains the original object and separately binds the selected
    current representation. Adding a graph member changes that representation
    digest even when its payload is unchanged. The existing reason and source
    selection remain authoritative only while every selected reference is still
    present in the current census at the recorded digest.
    """
    retained_objects = {
        item.object_id: item
        for item in tier_zero_manifest._namespace_objects(retained["objects"])
    }
    updates = deepcopy(document["representation_updates"])
    graph = next(item for item in retained_objects.values() if item.kind.value == "GRAPH")
    selected = [
        update for update in updates if update.get("object_id") == graph.object_id
    ]
    if len(selected) != 1:
        raise ValueError("PACKAGE_MIGRATION_GRAPH_REPRESENTATION_REQUIRED")
    harness_id = next(
        identifier
        for identifier, item in retained_objects.items()
        if item.kind.value == "HARNESS"
    )
    selected_harness = [
        update for update in updates if update.get("object_id") == harness_id
    ]
    if select_harness_launch_profile and not selected_harness:
        launch_paths = sorted({
            launch["path"]
            for launch in rows[harness_id]["payload"]
                ["direct_launch_denominator"]["launches"]
        })
        if any(path not in files for path in launch_paths):
            raise ValueError("PACKAGE_MIGRATION_HARNESS_REPRESENTATION_EVIDENCE_DIFFERS")
        updates.append({
            "object_id": harness_id,
            "retained_object_digest": retained_objects[harness_id].digest,
            "current_object_digest": retained_objects[harness_id].digest,
            "reason": (
                "The current HARNESS representation binds the reviewed direct-launch "
                "denominator, its reasons and unobserved gaps, exact launch identities, "
                "call ASTs, whole-source canonical ASTs and current source bytes. This "
                "does not establish reachability, runtime effects, confinement or full "
                "HARNESS conformance."
            ),
            "evidence": [
                {"path": path, "sha256": files[path]} for path in launch_paths
            ],
        })
    elif select_harness_launch_profile and len(selected_harness) != 1:
        raise ValueError("PACKAGE_MIGRATION_HARNESS_REPRESENTATION_REQUIRED")

    for update in updates:
        identifier = update.get("object_id")
        if identifier not in rows or identifier not in retained_objects:
            raise ValueError("PACKAGE_MIGRATION_REPRESENTATION_OBJECT_INVALID")
        for reference in update.get("evidence", []):
            path = reference.get("path")
            if path not in files:
                raise ValueError("PACKAGE_MIGRATION_REPRESENTATION_EVIDENCE_DIFFERS")
            reference["sha256"] = files[path]
        row = rows[identifier]
        payload = deepcopy(row["payload"])
        base = namespace_contracts.ancestors(registry, row["kind"])[-1]
        if base == "GRAPH":
            payload["element_kind"] = namespace_contracts.ancestors(
                registry, payload["element_kind"]
            )[-1]
        update["retained_object_digest"] = retained_objects[identifier].digest
        update["current_object_digest"] = NamespaceObject.create(
            row["object_id"], base, payload, row["operands"]
        ).digest
    return updates


def _harness_launch_calls(declarations: object) -> dict[str, str] | None:
    """Project the unique reviewed launch/call identity denominator."""

    if not isinstance(declarations, (list, tuple)):
        return None
    calls: dict[str, str] = {}
    for row in declarations:
        if not isinstance(row, dict):
            return None
        launch_id = row.get("launch_id")
        call_sha256 = row.get("call_sha256")
        if (
            type(launch_id) is not str
            or type(call_sha256) is not str
            or launch_id in calls
        ):
            return None
        calls[launch_id] = call_sha256
    return calls


def _is_exact_harness_review_transition(
    prior: object,
    catalog: object,
    discovery: object,
) -> bool:
    """Recognize only the installed four-coordinate HARNESS review advance."""

    prior_calls = _harness_launch_calls(prior)
    catalog_calls = _harness_launch_calls(catalog)
    observed_calls = _harness_launch_calls(
        discovery.get("launches") if type(discovery) is dict else None
    )
    return (
        type(discovery) is dict
        and discovery.get("status") == "PASS"
        and type(discovery.get("launches")) is list
        and prior_calls is not None
        and prior_calls == catalog_calls == observed_calls
        and _harness_review_semantics(prior) == _harness_review_semantics(catalog)
        and value_digest(prior) == _PACKAGE_HARNESS_REVIEW_TRANSITION["prior"]
        and value_digest(catalog) == _PACKAGE_HARNESS_REVIEW_TRANSITION["catalog"]
        and value_digest(discovery["launches"])
        == _PACKAGE_HARNESS_REVIEW_TRANSITION["observed"]
    )


def _harness_review_semantics(declarations: object) -> list[dict]:
    """Exclude only source-location bindings from one reviewed launch profile."""

    if not isinstance(declarations, (list, tuple)):
        return []
    excluded = {
        "line",
        "source_sha256",
        "source_ast_sha256",
        "container_sha256",
    }
    return [
        {key: deepcopy(value) for key, value in row.items() if key not in excluded}
        for row in declarations
        if isinstance(row, dict)
    ]


def _is_exact_harness_identity_transition(
    prior: object,
    catalog: object,
    discovery: object,
) -> bool:
    """Recognize only the reviewed workflow run-to-Popen replacement."""

    if (
        not isinstance(prior, (list, tuple))
        or not isinstance(catalog, (list, tuple))
        or type(discovery) is not dict
        or discovery.get("status") != "PASS"
        or type(discovery.get("launches")) is not list
    ):
        return False
    observed = discovery["launches"]
    collections = (prior, catalog, observed)
    indexes: list[dict[str, dict]] = []
    for rows in collections:
        index: dict[str, dict] = {}
        for row in rows:
            if type(row) is not dict or type(row.get("launch_id")) is not str:
                return False
            if row["launch_id"] in index:
                return False
            index[row["launch_id"]] = row
        indexes.append(index)
    prior_by_id, catalog_by_id, observed_by_id = indexes
    old_id = _PACKAGE_HARNESS_IDENTITY_REPLACEMENT["prior"]
    new_id = _PACKAGE_HARNESS_IDENTITY_REPLACEMENT["current"]
    common = set(prior_by_id) & set(catalog_by_id)
    if not (
        set(prior_by_id) - set(catalog_by_id) == {old_id}
        and set(catalog_by_id) - set(prior_by_id) == {new_id}
        and set(catalog_by_id) == set(observed_by_id)
        and all(
            prior_by_id[launch_id].get("call_sha256")
            == catalog_by_id[launch_id].get("call_sha256")
            for launch_id in common
        )
        and value_digest(list(prior))
        == _PACKAGE_HARNESS_IDENTITY_TRANSITION["prior"]
        and value_digest(list(catalog))
        == _PACKAGE_HARNESS_IDENTITY_TRANSITION["catalog"]
        and value_digest(observed)
        == _PACKAGE_HARNESS_IDENTITY_TRANSITION["observed"]
    ):
        return False
    prior_annotation = {
        key: prior_by_id[old_id].get(key)
        for key in (
            "necessity_reason",
            "observation_disposition",
            "unobserved_gaps",
        )
    }
    current_annotation = {
        key: catalog_by_id[new_id].get(key)
        for key in prior_annotation
    }
    return prior_annotation == current_annotation


_HARNESS_SCOPE_ANNOTATION = ("necessity_reason", "observation_disposition", "unobserved_gaps")
_HARNESS_SCOPE_SOURCE = ("source_sha256", "source_ast_sha256", "line", "container_sha256")


def _harness_scope_projection(row: dict) -> dict:
    """Project one launch to the identity, call AST, and reviewed annotation."""

    keys = ("launch_id", "call_sha256", *_HARNESS_SCOPE_ANNOTATION)
    return {key: deepcopy(row.get(key)) for key in keys}


def _harness_scope_pair(before: dict, after: dict) -> str:
    """Digest one changed launch as its prior projection and its reviewed successor."""

    return value_digest({
        "prior": _harness_scope_projection(before),
        "catalog": _harness_scope_projection(after),
    })


def _launch_index(rows: object) -> dict[str, dict] | None:
    """Index one launch denominator by identity; malformed or duplicate rows fail closed."""

    if not isinstance(rows, (list, tuple)):
        return None
    index: dict[str, dict] = {}
    for row in rows:
        if type(row) is not dict or type(row.get("launch_id")) is not str:
            return None
        if row["launch_id"] in index:
            return None
        index[row["launch_id"]] = row
    return index


def _is_exact_harness_scope_transition(
    prior: object,
    catalog: object,
    discovery: object,
    *,
    transition: dict[str, Any] | None = None,
) -> bool:
    """Recognize one exact installed HARNESS denominator advance.

    The predecessor, successor, and observed denominator must carry the exact
    reviewed digests.  Each removed, added, call-changed, annotation-changed, or
    source-only launch must then match its reviewed projection in exactly its
    reviewed class.  Partial, reordered, widened, forged, or future changes are
    outside this closed set and are never generalized from it.
    """

    if (
        type(discovery) is not dict
        or discovery.get("status") != "PASS"
        or type(discovery.get("launches")) is not list
    ):
        return False
    observed = discovery["launches"]
    prior_index = _launch_index(prior)
    catalog_index = _launch_index(catalog)
    observed_index = _launch_index(observed)
    spec = _PACKAGE_HARNESS_SCOPE_TRANSITION if transition is None else transition
    if (
        not isinstance(prior, (list, tuple))
        or not isinstance(catalog, (list, tuple))
        or prior_index is None
        or catalog_index is None
        or observed_index is None
        or value_digest(list(prior)) != spec["prior"]
        or value_digest(list(catalog)) != spec["catalog"]
        or value_digest(observed) != spec["observed"]
        or _harness_launch_calls(observed) != _harness_launch_calls(catalog)
    ):
        return False
    removed = sorted(set(prior_index) - set(catalog_index))
    added = sorted(set(catalog_index) - set(prior_index))
    call_changed: list[str] = []
    annotation_changed: list[str] = []
    source_only: list[str] = []
    for launch_id in sorted(set(prior_index) & set(catalog_index)):
        before, after = prior_index[launch_id], catalog_index[launch_id]
        if before.get("call_sha256") != after.get("call_sha256"):
            call_changed.append(launch_id)
        elif any(before.get(key) != after.get(key) for key in _HARNESS_SCOPE_ANNOTATION):
            annotation_changed.append(launch_id)
        elif any(before.get(key) != after.get(key) for key in _HARNESS_SCOPE_SOURCE):
            source_only.append(launch_id)
    reviewed = {
        "removed": {
            launch_id: value_digest(_harness_scope_projection(prior_index[launch_id]))
            for launch_id in removed
        },
        "added": {
            launch_id: value_digest(_harness_scope_projection(catalog_index[launch_id]))
            for launch_id in added
        },
        "call_changed": {
            launch_id: _harness_scope_pair(
                prior_index[launch_id], catalog_index[launch_id]
            )
            for launch_id in call_changed
        },
        "annotation_changed": {
            launch_id: _harness_scope_pair(
                prior_index[launch_id], catalog_index[launch_id]
            )
            for launch_id in annotation_changed
        },
        "source_only": {
            launch_id: value_digest(_harness_scope_projection(prior_index[launch_id]))
            for launch_id in source_only
        },
    }
    return all(reviewed[kind] == spec[kind] for kind in reviewed)


def _refresh_harness_launch_denominator(
    root: Path,
    row: dict,
    previous: dict | None,
    *,
    select_profile: bool,
    refresh_reviewed: bool,
    advance_reviewed: bool,
) -> None:
    """Bind current exact bytes while preserving reviewed launch semantics.

    The first explicit migration promotes the existing source-owned reviewed
    denominator into the HARNESS payload.  Later automatic migrations may
    update only exact source/container digests and diagnostic line numbers;
    changed launch identities or call ASTs remain a hard review boundary.

    A maintainer may deliberately advance that boundary only through the
    separate ``advance_reviewed`` input.  Automatic refresh recovers selection
    flags and uses ``refresh_reviewed`` internally, so those values must never
    imply authority to replace an established launch-call review.

    Each installed scope advance is bound to the exact predecessor, reviewed
    successor, and observed denominator digests, so it applies automatically
    only from that predecessor and never from any other one.
    """

    if package_harness_applicability.SELECTION_SURFACE not in row["surfaces"]:
        return
    selected = None
    prior_selected = None
    discovery = None
    exact_review_transition: dict[str, str] | None = None
    if advance_reviewed and not (select_profile and refresh_reviewed):
        raise ValueError("PACKAGE_HARNESS_ADVANCE_REQUIRES_EXPLICIT_REVIEW")
    reapply_reviewed = advance_reviewed
    if previous is not None:
        prior_selected = package_harness_applicability.declarations_from_manifest_owner(
            previous
        )
        if not reapply_reviewed:
            selected = prior_selected
    # An installed scope advance is exact and bound to the predecessor digest,
    # so polish refresh may apply it without a maintainer advance flag. Any
    # other predecessor keeps the ordinary reviewed-denominator boundary below.
    scope_applied = False
    scope_transition = None
    if prior_selected is not None:
        prior_digest = value_digest(list(prior_selected))
        prior_transitions = [row for row in _PACKAGE_HARNESS_SCOPE_TRANSITIONS if row["prior"] == prior_digest]
        if prior_transitions:
            target_digest = value_digest(list(package_harness_applicability.PACKAGE_LAUNCH_DECLARATIONS))
            matching = [row for row in prior_transitions if row["catalog"] == target_digest]
            if len(matching) != 1:
                raise ValueError("PACKAGE_HARNESS_SCOPE_TRANSITION_DIFFERS")
            scope_transition = matching[0]
    if scope_transition is not None:
        discovery = package_harness_applicability.discover_repository(root)
        if not _is_exact_harness_scope_transition(
            list(prior_selected),
            list(package_harness_applicability.PACKAGE_LAUNCH_DECLARATIONS),
            discovery,
            transition=scope_transition,
        ):
            raise ValueError("PACKAGE_HARNESS_SCOPE_TRANSITION_DIFFERS")
        scope_applied = True
        selected = None
        exact_review_transition = scope_transition
    if reapply_reviewed and prior_selected is not None and not scope_applied:
        prior_ids = {item["launch_id"] for item in prior_selected}
        catalog_declarations = (
            package_harness_applicability.PACKAGE_LAUNCH_DECLARATIONS
        )
        catalog_ids = {item["launch_id"] for item in catalog_declarations}
        discovery = package_harness_applicability.discover_repository(root)
        identity_transition = _is_exact_harness_identity_transition(
            list(prior_selected),
            list(catalog_declarations),
            discovery,
        )
        if prior_ids != catalog_ids and not identity_transition:
            raise ValueError("PACKAGE_HARNESS_REVIEWED_DENOMINATOR_CHANGED")
        source_transition = _is_exact_harness_review_transition(
            list(prior_selected),
            list(catalog_declarations),
            discovery,
        )
        if identity_transition:
            exact_review_transition = _PACKAGE_HARNESS_IDENTITY_TRANSITION
        elif source_transition:
            exact_review_transition = _PACKAGE_HARNESS_REVIEW_TRANSITION
        else:
            if _harness_review_semantics(prior_selected) != (
                _harness_review_semantics(catalog_declarations)
            ):
                raise ValueError("PACKAGE_HARNESS_REVIEWED_DENOMINATOR_CHANGED")
            # An ordinary re-review may refresh bytes and line locations only
            # when the source-wide AST and every direct call are unchanged.
            package_harness_applicability.refresh_source_bindings(
                root, prior_selected
            )
    if selected is None and not select_profile and not scope_applied:
        return
    baseline = (package_harness_applicability.PACKAGE_LAUNCH_DECLARATIONS
                if selected is None else selected)
    if selected is None:
        if discovery is None:
            discovery = package_harness_applicability.discover_repository(root)
        observed = {
            item["launch_id"]: item for item in discovery.get("launches", ())
        }
        catalog = {item["launch_id"]: item for item in baseline}
        if discovery.get("status") != "PASS" or set(observed) != set(catalog):
            raise ValueError("PACKAGE_HARNESS_REVIEWED_CATALOG_NOT_CURRENT")
        if exact_review_transition is None:
            for launch_id, reviewed in catalog.items():
                current = observed[launch_id]
                compared = {"source_sha256", "call_sha256"}
                if "container_sha256" in reviewed or "container_sha256" in current:
                    compared.add("container_sha256")
                if any(
                    reviewed.get(field) != current.get(field)
                    for field in compared
                ):
                    raise ValueError("PACKAGE_HARNESS_REVIEWED_CATALOG_NOT_CURRENT")
    refreshed = package_harness_applicability.refresh_source_bindings(
        root, baseline, allow_ast_bootstrap=selected is None
    )
    if (
        exact_review_transition is not None
        and value_digest(list(refreshed))
        != exact_review_transition["refreshed"]
    ):
        raise ValueError("PACKAGE_HARNESS_REVIEWED_CATALOG_NOT_CURRENT")
    row["payload"]["direct_launch_denominator"] = (
        package_harness_applicability.denominator_document(refreshed)
    )


_RETAINED_ROOT_TAKEOVER_SCHEMA = "verifier-retained-root-takeover-preview-1"
_RETAINED_ROOT_TAKEOVER_IDS = (
    "verifier-core-self",
    "vstd-data",
    "vstd-hardware",
    "vstd-package-object",
    "vstd-training",
)


def _retained_takeover_blocker(
    code: str,
    reason: str,
    **details: object,
) -> dict:
    """Return one stable, machine-readable refusal without raising on drift."""
    return {
        "code": code,
        "reason": reason,
        **{key: details[key] for key in sorted(details)},
    }


def _retained_takeover_audits() -> dict:
    """Load only the retained rows eligible for this preview-only transition."""
    from verifier.runtime.package_original_kind_catalog_retained import (
        RETAINED_ORIGINAL_KIND_AUDITS,
    )

    return {
        row.object_id: row
        for row in RETAINED_ORIGINAL_KIND_AUDITS
        if row.object_id in _RETAINED_ROOT_TAKEOVER_IDS
    }


def _retained_takeover_specs(semantic_specs: object | None) -> tuple:
    """Use the independently reviewed systems partition, never invented rows."""
    from verifier.runtime.package_semantic_ownership_domains_systems import (
        DOMAIN_SYSTEMS_OWNERSHIP_SPECS,
    )

    if semantic_specs is None:
        return tuple(DOMAIN_SYSTEMS_OWNERSHIP_SPECS)
    if (
        type(semantic_specs) not in {tuple, list}
        or tuple(semantic_specs) != tuple(DOMAIN_SYSTEMS_OWNERSHIP_SPECS)
    ):
        return ()
    return tuple(DOMAIN_SYSTEMS_OWNERSHIP_SPECS)


def _retained_takeover_fragment(spec: object) -> dict:
    """Project one immutable ownership row into JSON-only preview evidence."""
    return {
        "object_id": spec.object_id,
        "primary_kind": spec.primary_kind,
        "specializations": list(spec.specializations),
        "owned_paths": list(spec.owned_paths),
        "representation_role": spec.representation_role,
        "necessity_reason": spec.necessity_reason,
        "consequence_boundary": spec.consequence_boundary,
        "operands": {role: list(targets) for role, targets in spec.operands},
        "root_role_decisions": [
            {
                "kind": decision.kind,
                "status": decision.status,
                "reason": decision.reason,
            }
            for decision in spec.root_role_decisions
        ],
    }


def _retained_takeover_context(
    document: dict,
    root_id: str,
    semantic_specs: object | None,
) -> tuple[object | None, dict | None, tuple[dict, ...]]:
    """Select one exact audit, current row and every overlapping source fragment."""
    audit = _retained_takeover_audits().get(root_id)
    rows = (
        document.get("namespace", {}).get("objects", ())
        if type(document) is dict
        else ()
    )
    matches = [
        row
        for row in rows
        if type(row) is dict and row.get("object_id") == root_id
    ] if type(rows) is list else []
    current = matches[0] if len(matches) == 1 else None
    audit_paths = set(audit.expected_owned_paths) if audit is not None else set()
    fragments = tuple(
        sorted(
            (
                _retained_takeover_fragment(spec)
                for spec in _retained_takeover_specs(semantic_specs)
                if audit_paths.intersection(getattr(spec, "owned_paths", ()))
            ),
            key=lambda row: row["object_id"],
        )
    )
    return audit, current, fragments


def _retained_takeover_installed_declaration(root_id: str) -> dict | None:
    """Return the frozen Tier-0 root declaration, independent of the input file."""
    for item in tier_zero_manifest._namespace_objects(
        tier_zero_manifest.installed_object_declarations()
    ):
        if item.object_id == root_id:
            return item.to_dict()
    return None


def _retained_takeover_candidate(
    document: dict,
    root_id: str,
    semantic_specs: object | None,
) -> dict:
    """Build a proposed same-ID row without applying it to the package graph."""
    from verifier.runtime.package_original_kind_profiles import owned_path_set_digest

    audit, current, fragments = _retained_takeover_context(
        document, root_id, semantic_specs
    )
    installed = _retained_takeover_installed_declaration(root_id)
    fragment_paths = sorted({
        path for fragment in fragments for path in fragment["owned_paths"]
    })
    specializations = sorted({
        kind for fragment in fragments for kind in fragment["specializations"]
    })
    current = current or {}
    audit_paths = tuple(audit.expected_owned_paths) if audit is not None else ()
    audit_hashes = tuple(audit.source_sha256) if audit is not None else ()
    return {
        "retained_root_id": root_id,
        "object_id": root_id,
        "primary_kind": audit.expected_primary if audit is not None else None,
        "representation_role": (
            installed["payload"]["representation_role"]
            if installed is not None else None
        ),
        "operands": deepcopy(installed["operands"]) if installed is not None else {},
        "owned_paths": fragment_paths,
        "owned_path_set_digest": (
            owned_path_set_digest(fragment_paths) if fragment_paths else None
        ),
        "source_sha256": {
            path: digest for path, digest in zip(audit_paths, audit_hashes)
        },
        "specializations": specializations,
        # A planner cannot silently rewrite reviewed reasons or evidence. The
        # role and obligation denominator is checked separately below.
        "reason": deepcopy(current.get("reason")),
        "classification": deepcopy(current.get("classification", {})),
        "obligations": deepcopy(current.get("obligations", {})),
        "source_fragments": [deepcopy(fragment) for fragment in fragments],
    }


def _retained_takeover_binding_differences(
    prefix: str,
    retained: object,
    proposed: object,
) -> list[dict]:
    """Expose reason/declaration/evidence loss instead of one opaque inequality."""
    if type(retained) is not dict or type(proposed) is not dict:
        return [_retained_takeover_blocker(
            prefix + "_BINDINGS_DIFFER",
            "The proposed binding map is not the exact retained mapping.",
        )]
    blockers: list[dict] = []
    retained_ids = set(retained)
    proposed_ids = set(proposed)
    if retained_ids != proposed_ids:
        blockers.append(_retained_takeover_blocker(
            prefix + "_SET_DIFFERS",
            "The proposed binding identifiers do not preserve the retained denominator.",
            missing=sorted(retained_ids - proposed_ids),
            unexpected=sorted(proposed_ids - retained_ids),
        ))
    for identifier in sorted(retained_ids & proposed_ids):
        before = retained[identifier]
        after = proposed[identifier]
        if type(before) is not dict or type(after) is not dict:
            blockers.append(_retained_takeover_blocker(
                prefix + "_BINDING_DIFFERS",
                "A proposed binding is not the exact retained structured record.",
                identifier=identifier,
            ))
            continue
        for field, suffix in (
            ("reason", "_REASON_DIFFERS"),
            ("declaration", "_DECLARATION_DIFFERS"),
            ("evidence", "_EVIDENCE_DIFFERS"),
        ):
            if before.get(field) != after.get(field):
                blockers.append(_retained_takeover_blocker(
                    prefix + suffix,
                    "The proposed binding does not preserve retained " + field + ".",
                    identifier=identifier,
                ))
        omitted = {"reason", "declaration", "evidence"}
        if (
            {key: value for key, value in before.items() if key not in omitted}
            != {key: value for key, value in after.items() if key not in omitted}
        ):
            blockers.append(_retained_takeover_blocker(
                prefix + "_FIELDS_DIFFER",
                "The proposed binding changes retained fields outside reason, declaration, and evidence.",
                identifier=identifier,
            ))
    return blockers


def _retained_takeover_cycle(rows: list[dict], root_id: str, operands: dict) -> list[str]:
    """Return one deterministic cycle in the proposed operand graph, if any."""
    adjacency: dict[str, set[str]] = {}
    for row in rows:
        if type(row) is not dict or type(row.get("object_id")) is not str:
            continue
        object_id = row["object_id"]
        selected = operands if object_id == root_id else row.get("operands")
        targets: set[str] = set()
        if type(selected) is dict:
            for role, values in selected.items():
                if role == "members" and row.get("kind") == "GRAPH":
                    continue
                if type(values) is list:
                    targets.update(value for value in values if type(value) is str)
        adjacency[object_id] = targets
    state: dict[str, int] = {}
    stack: list[str] = []
    positions: dict[str, int] = {}

    def visit(node: str) -> list[str]:
        state[node] = 1
        positions[node] = len(stack)
        stack.append(node)
        for target in sorted(adjacency.get(node, ())):
            if target not in adjacency:
                continue
            if state.get(target, 0) == 0:
                found = visit(target)
                if found:
                    return found
            elif state.get(target) == 1:
                return stack[positions[target]:] + [target]
        stack.pop()
        positions.pop(node, None)
        state[node] = 2
        return []

    for node in sorted(adjacency):
        if state.get(node, 0) == 0:
            found = visit(node)
            if found:
                return found
    return []


def retained_root_takeover_blockers(
    root: Path,
    document: dict,
    candidate: object,
    *,
    semantic_specs: object | None = None,
) -> tuple[dict, ...]:
    """Validate one preview-only same-ID takeover; never mutate the manifest."""
    from verifier.runtime.package_original_kind_profiles import owned_path_set_digest

    blockers: list[dict] = []
    if type(candidate) is not dict:
        return (_retained_takeover_blocker(
            "RETAINED_ROOT_CANDIDATE_MALFORMED",
            "A takeover candidate must be an exact dictionary.",
        ),)
    try:
        canonical_bytes(candidate)
    except (TypeError, ValueError, OverflowError):
        return (_retained_takeover_blocker(
            "RETAINED_ROOT_CANDIDATE_NOT_CANONICAL_JSON",
            "A takeover candidate must contain only canonical JSON values.",
        ),)
    expected_fields = {
        "retained_root_id", "object_id", "primary_kind", "representation_role",
        "operands", "owned_paths", "owned_path_set_digest", "source_sha256",
        "specializations", "reason", "classification", "obligations",
        "source_fragments",
    }
    candidate_fields = set(candidate)
    if candidate_fields != expected_fields:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_CANDIDATE_FIELDS_DIFFER",
            "The takeover candidate fields differ from the source-bound schema.",
            missing=sorted(expected_fields - candidate_fields),
            unexpected=sorted(
                (repr(key) for key in candidate_fields - expected_fields)
            ),
        ))
    if semantic_specs is not None:
        from verifier.runtime.package_semantic_ownership_domains_systems import (
            DOMAIN_SYSTEMS_OWNERSHIP_SPECS,
        )

        if (
            type(semantic_specs) not in {tuple, list}
            or tuple(semantic_specs) != tuple(DOMAIN_SYSTEMS_OWNERSHIP_SPECS)
        ):
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_SEMANTIC_CATALOG_DIFFERS",
                "A caller-supplied semantic catalog differs from current reviewed source ownership.",
            ))
    root_id = candidate.get("retained_root_id")
    if type(root_id) is not str or root_id not in _RETAINED_ROOT_TAKEOVER_IDS:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_ID_NOT_ELIGIBLE",
            "The candidate does not name one exact retained root under review.",
            observed=root_id,
        ))
        return tuple(sorted(blockers, key=canonical_bytes))
    audit, _, expected_fragments = _retained_takeover_context(
        document, root_id, semantic_specs
    )
    installed = _retained_takeover_installed_declaration(root_id)
    if audit is None or installed is None:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_AUDIT_OR_DECLARATION_MISSING",
            "The retained audit and frozen Tier-0 declaration must both exist.",
            object_id=root_id,
        ))
        return tuple(sorted(blockers, key=canonical_bytes))

    if candidate.get("object_id") != root_id:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_SAME_ID_REQUIRED",
            "A same-kind child cannot substitute for the retained root identity.",
            expected=root_id,
            observed=candidate.get("object_id"),
        ))
    if candidate.get("primary_kind") != audit.expected_primary:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_ORIGINAL_KIND_DIFFERS",
            "The proposed primary kind differs from the retained source audit.",
            expected=audit.expected_primary,
            observed=candidate.get("primary_kind"),
        ))
    expected_role = installed["payload"]["representation_role"]
    if candidate.get("representation_role") != expected_role:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_REPRESENTATION_ROLE_DIFFERS",
            "The proposed representation role differs from the frozen root declaration.",
            expected=expected_role,
            observed=candidate.get("representation_role"),
        ))
    proposed_operands = candidate.get("operands")
    if proposed_operands != installed["operands"]:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_OPERANDS_DIFFER",
            "The proposed full operand mapping differs from the retained root layout.",
            expected=installed["operands"],
            observed=proposed_operands,
        ))

    expected_paths = list(audit.expected_owned_paths)
    if owned_path_set_digest(audit.expected_owned_paths) != audit.expected_owned_path_set_digest:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_AUDIT_PATH_DIGEST_INVALID",
            "The retained audit's path denominator does not match its sealed digest.",
            object_id=root_id,
        ))
    proposed_paths = candidate.get("owned_paths")
    if proposed_paths != expected_paths:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_PATHS_DIFFER",
            "The source-fragment path union does not equal the retained audit denominator.",
            expected=expected_paths,
            observed=proposed_paths,
        ))
    proposed_path_digest = None
    if type(proposed_paths) is list and proposed_paths:
        try:
            proposed_path_digest = owned_path_set_digest(proposed_paths)
        except (TypeError, ValueError):
            pass
    if (
        candidate.get("owned_path_set_digest") != proposed_path_digest
        or proposed_path_digest != audit.expected_owned_path_set_digest
    ):
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_PATH_DIGEST_DIFFERS",
            "The proposed path-set digest is not both self-consistent and audit-bound.",
            audit=audit.expected_owned_path_set_digest,
            observed=candidate.get("owned_path_set_digest"),
            recomputed=proposed_path_digest,
        ))

    expected_sources = {
        path: digest
        for path, digest in zip(audit.expected_owned_paths, audit.source_sha256)
    }
    if candidate.get("source_sha256") != expected_sources:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_SOURCE_DENOMINATOR_DIFFERS",
            "The proposed source digest map differs from the retained audit.",
        ))
    try:
        resolved_root = Path(root).resolve()
    except OSError:
        resolved_root = None
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_SOURCE_ROOT_UNAVAILABLE",
            "The selected repository root cannot be resolved for source rebinding.",
        ))
    for path, expected in expected_sources.items():
        if resolved_root is None:
            break
        try:
            source = (resolved_root / path).resolve()
        except OSError:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_SOURCE_UNAVAILABLE",
                "An audited source path cannot be resolved for source rebinding.",
                path=path,
            ))
            continue
        try:
            source.relative_to(resolved_root)
        except ValueError:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_SOURCE_OUTSIDE_REPOSITORY",
                "An audited source resolves outside the selected repository.",
                path=path,
            ))
            continue
        try:
            observed = bytes_digest(source.read_bytes()) if source.is_file() else None
        except OSError:
            observed = None
        if observed != expected:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_SOURCE_DRIFT",
                "Current source bytes do not match the retained review digest.",
                expected=expected,
                observed=observed,
                path=path,
            ))

    proposed_fragments = candidate.get("source_fragments")
    if type(proposed_fragments) is list:
        for fragment in proposed_fragments:
            if type(fragment) is dict and fragment.get("operands") not in ({}, None):
                blockers.append(_retained_takeover_blocker(
                    "CHILD_OPERAND_INHERITANCE_FORBIDDEN",
                    "A child source row cannot inherit the retained root's operand edges.",
                    child_object_id=fragment.get("object_id"),
                ))
    if proposed_fragments != list(expected_fragments):
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_SOURCE_FRAGMENTS_DIFFER",
            "The proposed source fragments differ from current reviewed ownership rows.",
        ))
    fragment_path_owners: dict[str, list[str]] = {}
    for fragment in expected_fragments:
        for path in fragment["owned_paths"]:
            fragment_path_owners.setdefault(path, []).append(fragment["object_id"])
    overlaps = {
        path: sorted(owners)
        for path, owners in sorted(fragment_path_owners.items())
        if len(owners) != 1
    }
    if overlaps:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_SOURCE_PATH_OVERLAP",
            "A retained source path is claimed by more than one semantic fragment.",
            overlaps=overlaps,
        ))
    wrong_fragment_kinds = sorted(
        fragment["object_id"] + ":" + fragment["primary_kind"]
        for fragment in expected_fragments
        if fragment["primary_kind"] != audit.expected_primary
    )
    if wrong_fragment_kinds:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_SOURCE_FRAGMENT_KIND_DIFFERS",
            "A source fragment has no source-established same-kind takeover relation.",
            fragments=wrong_fragment_kinds,
        ))
    decision_statuses: dict[str, set[str]] = {}
    for fragment in expected_fragments:
        for decision in fragment["root_role_decisions"]:
            decision_statuses.setdefault(decision["kind"], set()).add(
                decision["status"]
            )
    conflicts = {
        kind: sorted(statuses)
        for kind, statuses in sorted(decision_statuses.items())
        if len(statuses) > 1
    }
    if conflicts:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_FRAGMENT_ROLE_DECISIONS_CONFLICT",
            "Source fragments disagree on an accumulated root-role decision.",
            conflicts=conflicts,
        ))

    namespace = document.get("namespace", {}) if type(document) is dict else {}
    rows = namespace.get("objects", ()) if type(namespace) is dict else ()
    rows = rows if type(rows) is list else []
    root_rows = [
        row for row in rows
        if type(row) is dict and row.get("object_id") == root_id
    ]
    if len(root_rows) != 1:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_MANIFEST_ROW_COUNT_DIFFERS",
            "Exactly one current namespace row must own the retained identity.",
            count=len(root_rows),
        ))
    current = root_rows[0] if len(root_rows) == 1 else None
    graph_rows = [
        row for row in rows
        if type(row) is dict and row.get("kind") == "GRAPH"
    ]
    if len(graph_rows) != 1:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_GRAPH_ROW_COUNT_DIFFERS",
            "Exactly one GRAPH row must declare package membership.",
            count=len(graph_rows),
        ))
    else:
        members = graph_rows[0].get("operands", {}).get("members", [])
        member_count = members.count(root_id) if type(members) is list else 0
        if member_count != 1:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_GRAPH_MEMBERSHIP_COUNT_DIFFERS",
                "The retained identity must occur exactly once in GRAPH membership.",
                count=member_count,
            ))

    retained_rows = document.get("objects", ()) if type(document) is dict else ()
    retained_rows = retained_rows if type(retained_rows) is list else []
    retained_matches = [
        row for row in retained_rows
        if type(row) is dict and row.get("object_id") == root_id
    ]
    if len(retained_matches) != 1:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_DECLARATION_COUNT_DIFFERS",
            "Exactly one retained Tier-0 declaration must define the root.",
            count=len(retained_matches),
        ))
    else:
        expected_retained = next(
            row for row in tier_zero_manifest.installed_object_declarations()
            if row["object_id"] == root_id
        )
        if retained_matches[0] != expected_retained:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_DECLARATION_DIFFERS",
                "The retained Tier-0 declaration differs from the installed root.",
            ))

    for path in audit.expected_owned_paths:
        surface = "file:" + path
        owners = sorted(
            row.get("object_id")
            for row in rows
            if type(row) is dict and surface in row.get("surfaces", ())
        )
        if owners != [root_id]:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_PATH_OWNER_DUPLICATED"
                if owners else "RETAINED_ROOT_PATH_OWNER_MISSING",
                "Each retained source path must have exactly one current root owner.",
                owners=owners,
                path=path,
            ))

    if current is not None:
        if current.get("kind") != audit.expected_primary:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_CURRENT_KIND_DIFFERS",
                "The current namespace row changed the audited root kind.",
                expected=audit.expected_primary,
                observed=current.get("kind"),
            ))
        if current.get("payload", {}).get("representation_role") != expected_role:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_CURRENT_REPRESENTATION_ROLE_DIFFERS",
                "The current namespace row changed the retained representation role.",
            ))
        if current.get("operands") != installed["operands"]:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_CURRENT_OPERANDS_DIFFER",
                "The current namespace row changed the retained operand layout.",
            ))
        if candidate.get("reason") != current.get("reason"):
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_OBJECT_REASON_DIFFERS",
                "The proposed row does not preserve the current reviewed object reason.",
            ))
        blockers.extend(_retained_takeover_binding_differences(
            "RETAINED_ROOT_CLASSIFICATION",
            current.get("classification"),
            candidate.get("classification"),
        ))
        blockers.extend(_retained_takeover_binding_differences(
            "RETAINED_ROOT_OBLIGATION_BINDING",
            current.get("obligations"),
            candidate.get("obligations"),
        ))
        current_roles = current.get("specializations")
        proposed_roles = candidate.get("specializations")
        if current_roles != proposed_roles:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_SEMANTIC_ROLES_DIFFER",
                "The child source-role union differs from current retained root roles.",
                current=current_roles,
                proposed=proposed_roles,
            ))
        try:
            registry = namespace_contracts.namespace_registry(
                namespace.get("extensions", ())
            )
        except (TypeError, ValueError):
            registry = {}
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_NAMESPACE_REGISTRY_INVALID",
                "The namespace registry cannot establish an obligation denominator.",
            ))
        candidate_roles = [candidate.get("primary_kind")]
        if type(proposed_roles) is list:
            candidate_roles.extend(proposed_roles)
        expected_obligations = sorted({
            obligation.id
            for role in candidate_roles
            if type(role) is str and role in registry
            for obligation in registry[role].obligations
        })
        current_obligations = current.get("obligations")
        current_obligation_ids = (
            sorted(current_obligations) if type(current_obligations) is dict else []
        )
        if expected_obligations != current_obligation_ids:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_OBLIGATION_SET_DIFFERS",
                "The proposed role union and retained obligation identifiers differ.",
                missing=sorted(set(expected_obligations) - set(current_obligation_ids)),
                unexpected=sorted(set(current_obligation_ids) - set(expected_obligations)),
            ))

    if audit.expected_primary == "OBJECT" and candidate.get("owned_paths"):
        blockers.append(_retained_takeover_blocker(
            "GENERIC_OBJECT_FALLBACK_ONLY",
            "Generic OBJECT ownership cannot establish a source-specific semantic takeover.",
            object_id=root_id,
            status="UNKNOWN",
        ))

    if type(proposed_operands) is dict:
        row_ids = {
            row.get("object_id")
            for row in rows
            if type(row) is dict and type(row.get("object_id")) is str
        }
        missing_targets = sorted({
            target
            for targets in proposed_operands.values()
            if type(targets) is list
            for target in targets
            if type(target) is str and target not in row_ids
        })
        if missing_targets:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_OPERAND_TARGET_MISSING",
                "A proposed operand target is not a current graph member.",
                targets=missing_targets,
            ))
        cycle = _retained_takeover_cycle(rows, root_id, proposed_operands)
        if cycle:
            blockers.append(_retained_takeover_blocker(
                "RETAINED_ROOT_OPERAND_CYCLE",
                "The proposed same-ID takeover would make the operand graph cyclic.",
                cycle=cycle,
            ))
    else:
        blockers.append(_retained_takeover_blocker(
            "RETAINED_ROOT_OPERANDS_MALFORMED",
            "The proposed operand map must be a dictionary of target lists.",
        ))

    return tuple(sorted(blockers, key=canonical_bytes))


def preview_retained_root_takeovers(
    root: Path,
    document: dict,
    *,
    semantic_specs: object | None = None,
) -> dict:
    """Plan, but never apply, the five retained-root ownership transitions."""
    rows = []
    for root_id in _RETAINED_ROOT_TAKEOVER_IDS:
        candidate = _retained_takeover_candidate(document, root_id, semantic_specs)
        blockers = retained_root_takeover_blockers(
            root, document, candidate, semantic_specs=semantic_specs
        )
        status = (
            "READY" if not blockers
            else "UNKNOWN" if any(
                blocker.get("status") == "UNKNOWN" for blocker in blockers
            )
            else "BLOCKED"
        )
        rows.append({
            "object_id": root_id,
            "status": status,
            "proposed": candidate,
            "blockers": [deepcopy(blocker) for blocker in blockers],
        })
    body = {
        "schema_version": _RETAINED_ROOT_TAKEOVER_SCHEMA,
        "status": "READY" if all(row["status"] == "READY" for row in rows) else "BLOCKED",
        "claim_boundary": (
            "Preview-only same-ID retained-root ownership planning. READY would establish "
            "only that the exact source-bound transition is structurally eligible; this "
            "function never mutates the manifest, proves mechanism truth, or executes a takeover."
        ),
        "candidates": rows,
    }
    return {**body, "digest": value_digest(body)}


def _apply_explanation_schema_actor_review(
    root: Path,
    rows: dict[str, dict[str, Any]],
    previous: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    consequence_graph: dict[str, Any] | None,
    reason_selection: Any,
    *,
    requested: bool,
    current_source_profile: bool,
) -> None:
    """Compile the finite opt-in and reproduce enrolled answers on ordinary refresh."""
    catalog = package_original_kind_catalog
    enrolled = catalog.explanation_schema_actor_selected(previous)
    if not requested and not enrolled:
        return
    if not current_source_profile:
        raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_REVIEW_AND_SOURCE_PROFILE_REQUIRED")
    compiled, _ = catalog.compile_explanation_schema_actor(
        root, rows, files, consequence_graph, reason_selection=reason_selection,
    )
    if enrolled:
        catalog.require_current_explanation_schema_actor(previous, compiled)
    rows[catalog._EXPLANATION_SCHEMA_ACTOR_OWNER]["classification"][
        catalog._EXPLANATION_SCHEMA_ACTOR_KIND
    ] = compiled


def _apply_component_index_schema_actor_review(
    root: Path,
    rows: dict[str, dict[str, Any]],
    previous: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    consequence_graph: dict[str, Any] | None,
    reason_selection: Any,
    *,
    requested: bool,
    current_source_profile: bool,
) -> None:
    """Compile the finite opt-in and reproduce enrolled answers on ordinary refresh."""
    catalog = package_original_kind_catalog
    enrolled = catalog.component_index_schema_actor_selected(previous)
    if not requested and not enrolled:
        return
    if not current_source_profile:
        raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_REVIEW_AND_SOURCE_PROFILE_REQUIRED")
    compiled, _ = catalog.compile_component_index_schema_actor(
        root, rows, files, consequence_graph, reason_selection=reason_selection,
    )
    if enrolled:
        catalog.require_current_component_index_schema_actor(previous, compiled)
    rows[catalog._COMPONENT_INDEX_SCHEMA_ACTOR_OWNER]["classification"][
        "ACTOR"
    ] = compiled


def _apply_metadata_schema_reviews(
    root: Path,
    rows: dict[str, dict[str, Any]],
    previous: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    consequence_graph: dict[str, Any] | None,
    reason_selection: Any,
    *,
    requested: bool,
    current_source_profile: bool,
    selection_namespace: dict[str, Any] | None = None,
) -> None:
    """Enroll the exact metadata batch and recompile any already enrolled cases."""
    provider = package_original_kind_catalog.repository_assets
    enrolled = set(provider.metadata_schema_roles_selected(previous))
    if not requested and not enrolled:
        return
    if not current_source_profile:
        raise ValueError("PACKAGE_METADATA_SCHEMA_REVIEW_AND_SOURCE_PROFILE_REQUIRED")
    selected = provider.metadata_schema_role_keys() if requested else ()
    selected += tuple(sorted(enrolled.difference(selected)))
    decisions = {}
    for owner, kind in selected:
        compiled, _ = provider.compile_metadata_schema_role(
            root, rows, files, consequence_graph, owner, kind, reason_selection,
            selection_namespace=selection_namespace,
        )
        if (owner, kind) in enrolled:
            provider.require_current_metadata_schema_role(previous, compiled, owner, kind)
        decisions[owner, kind] = compiled
    for (owner, kind), decision in decisions.items():
        rows[owner]["classification"][kind] = decision

def _apply_document_policy_denials(
    root: Path, rows: dict[str, dict[str, Any]], previous: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str], consequence_graph: dict[str, Any] | None, reason_selection: Any,
    *, requested: bool, current_source_profile: bool, scope: str = "SPACE_TIME",
) -> None:
    provider = package_original_kind_catalog.repository_assets
    enrolled = provider.retained_document_policy_selected(previous, scope)
    if not requested and not enrolled:
        return
    if not current_source_profile:
        raise ValueError("DOCUMENT_POLICY_REVIEW_AND_SOURCE_PROFILE_REQUIRED")
    compiled = provider.compile_document_policy_denials(root, rows, files, consequence_graph, reason_selection, scope=scope)
    for owner, decisions in compiled.items():
        rows[owner]["classification"].update(decisions)


def _remember_reviewed_classification(
    receipts: dict | None, owner: str, kind: str, cell: dict, producer: str,
) -> None:
    if receipts is not None:
        semantic = {**cell, "reason": _compiled_classification_reason(cell["status"], cell["reason"])}
        receipts[(owner, kind)] = (producer, value_digest(semantic))


# Exact source inventories before and after the two package-coordinate documentation updates.
_DOCUMENT_FACET_SOURCE_REVIEWS = {
    "vstd-repository-admission-assets": {
        ("sha256:032dce82b6c64840b901fea01534ac0655f2b3876ad204d6b206e30e82bf5434",
         "sha256:64e601106ea2adea74a2cbfe786bc2f7b6fff5c899ac2cf9bc9d425872922167"),
        ("sha256:64e601106ea2adea74a2cbfe786bc2f7b6fff5c899ac2cf9bc9d425872922167",
         "sha256:55705d133832c99c61eec4cc78b9e2e7ffbd7a8df6cb3fd18659039e0b812e98"),
        ("sha256:888948463832cc85e20070b6ec4a51f5feb8eb2dd06989cecea240c974bdf5f7",
         "sha256:ad442f41cec150ef24186f0396e3937f83f6ec1abea1fc3d57bd66b21dc4d763"),
        ("sha256:ad442f41cec150ef24186f0396e3937f83f6ec1abea1fc3d57bd66b21dc4d763",
         "sha256:a552bc9e37eb9fb9dad3ec81bb7f903bb326b3cbd06a6534641faf1a7b89631b"),
        ("sha256:a552bc9e37eb9fb9dad3ec81bb7f903bb326b3cbd06a6534641faf1a7b89631b",
         "sha256:032dce82b6c64840b901fea01534ac0655f2b3876ad204d6b206e30e82bf5434"),
        # Polish 4: only the package contract coverage schema changed (clause and
        # residual tiers admit 4).
        ("sha256:55705d133832c99c61eec4cc78b9e2e7ffbd7a8df6cb3fd18659039e0b812e98",
         "sha256:b4d77d42c131d716438d0c0596373be6f6f55cd9faef42975b3bf70a335a8914"),
    },
    "vstd-package-polish-assets": {
        ("sha256:04b3efb2b4c8f60c87f0c24569d0982a8eded90ced114828650bb0c1baecba6e",
         "sha256:c91107e41a29399e81c4cef46726cc6a0b0493c715ccbdb425f2f5ab9f385164"),
        ("sha256:c91107e41a29399e81c4cef46726cc6a0b0493c715ccbdb425f2f5ab9f385164",
         "sha256:426ca23b967112c08e08c3cc845a06bda337b40d419441e47ef40caefa74932c"),
        ("sha256:426ca23b967112c08e08c3cc845a06bda337b40d419441e47ef40caefa74932c",
         "sha256:4ac68dd2b3434c429d8017dffd0e71387380337771eefbb6532d8e7778b2391f"),
        # Polish 4: only the package polish, capacity, publication-rejected and
        # refresh-blocked schemas changed (Tier 4 CLOSURE enums, closure native
        # diagnostics branches, and the bounded coarse machine_environment object).
        ("sha256:4ac68dd2b3434c429d8017dffd0e71387380337771eefbb6532d8e7778b2391f",
         "sha256:e15d6441256079fbeb436d3f09efb90c31ca33bba51a564cad549df5a18f0f44"),
    },
    "vstd-repository-release-procedure-policy": {
        ("sha256:d238dd6fdb3e4c95fb79f729520bf19c88232d6837a3ac45e206230d34a6811f",
         "sha256:45cbfcceb15232d55f2481d75cceee590ed677d0a47a3979a7acc6500d62c4e5"),
    },
    "vstd-package-self-polish-assets": {
        ("sha256:44c21b3d91b625cf3e4a927ba5965b5cfd0566dda1c254f8bc8e14acb4502690",
         "sha256:89011039f9b9e3de3f0fee804a2ab0441b8d22a0c9d58c93092b61454883e1c9"),
    },
}

_DISPATCH_TEST_FACET_BASES = {
    "vstd-test-fixture-harness": "sha256:4d05bd72b6dc2a6a6eef9b5252a8011b8c5060a3f76cdf138351dfb36976425e",
    "vstd-test-current-object-regressions": "sha256:0ff0360cb7841da55b327121d86e4b0db063de0b72149886a6513d31f82e8b37",
    "vstd-test-governance-authority-regressions": "sha256:5521530346379fe6a9df436c9b89cc303315b1c1fa1a0c3f741cb1347d14ea0c",
    "vstd-test-namespace-admission-regressions": "sha256:b2c2da59a01d167f17525bb20509b1110e17e4ceb10dd68a73c14fda7ab9a3a2",
    "vstd-test-runtime-execution-regressions": "sha256:5e68b94d7aac7c863e58aa30f8775c836398a67ca3ed5ccfb879ea681aff769f",
}

_FIXTURE_RECOVERY_TEST_FACET_BASES = {
    "vstd-test-current-object-regressions": "sha256:37d882d4da2e47db2dbc8fe0bd5859b94e99c295421a5acb56fcb053cf8941e6",
    "vstd-test-governance-authority-regressions": "sha256:199806de4d4b0b50c87c7e2536bcef583a719e0b61952ea8f7aff74cadb78ce9",
    "vstd-test-namespace-admission-regressions": "sha256:403d887f594d26ed5ed21f6a9f92bae62d8e0d971121aed15c731a4a361461c6",
    "vstd-test-runtime-execution-regressions": "sha256:4765c1fe8604834503baaa202c7270c92a1b96265900c6769695358a3db5260c"
}


_INSTALLED_TEST_FACET_BASES = {
    "vstd-test-current-object-regressions": "sha256:db0e38084da9b24018d00dfc811f83dbcc1402bfa3a8d3ec7a9e8147fd6cda1b",
    "vstd-test-governance-authority-regressions": "sha256:85d091d13dad9efbdb50ba44a68d216399949f3520dde812ca2dc879947fe22a",
    "vstd-test-namespace-admission-regressions": "sha256:bdc2c9688c9b70e1eb538319b41d6438c6cfe4d2e3cfcc5dc6a2e1ad550b3170",
    "vstd-test-runtime-execution-regressions": "sha256:a354da61c3aa1dd3d9c3bc94b272dd8f183f7d174b1abe1af56fa2278848eb99",
}


_PARTITION_FACET_ROLES = {
    "vstd-corrigibility-control-assets": ("POLICY", "PROTOCOL"),
    "vstd-repository-admission-assets": ("POLICY", "PROTOCOL"),
    "vstd-documentation-derived-metadata": ("ACTUATOR",),
    "vstd-package-polish-assets": ("POLICY", "PROTOCOL"),
    "vstd-package-manifest-migration-controller": (
        "ACTUATOR", "CONTROLLER", "LEDGER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
    **dict.fromkeys(_DISPATCH_TEST_FACET_BASES,
                    ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION")),
    "vstd-test-polish-regressions": (
        "ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
    "vstd-test-release-publication-regressions": (
        "ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
    "vstd-repository-release-procedure-policy": ("POLICY",),
    "vstd-package-self-polish-assets": ("POLICY", "PROTOCOL"),
    "vstd-public-source-policy-gates": (
        "ACTUATOR", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
}


_PUBLISHED_PARTITION_DEMANDS = {
    "vstd-package-manifest-migration-controller": (
        "sha256:0e4a68dca6485a0bbcd057303ef40a996608dfd736721dfaa72ddc72cb1ef1f8",
        ("ACTUATOR", "CONTROLLER", "LEDGER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
    ),
    "vstd-public-cli-dispatch": (
        "sha256:7c8b5869779536a2aec729566c2f7b5df1c6fe8dc390fc64e0e246e88820d149",
        ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
    ),
    "vstd-public-reference-generation": (
        "sha256:698cb83a16c8db4b7af360332f3e4009f2a516fc73b54614896769dcb6868426",
        ("ACTUATOR", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
    ),
    "vstd-test-runtime-execution-regressions": (
        "sha256:a04aebd2ce3e3a48fe25348952addb34cd7fe99c506e7ab8a260166baf5eafbf",
        ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
    ),
}


def _published_partition_declarations(root, previous, rows, files):
    """Replay reviewed declarations for four exact published demand-only owner rows."""
    results = {}
    for owner, (opening, roles) in _PUBLISHED_PARTITION_DEMANDS.items():
        prior, row = previous.get(owner), rows.get(owner)
        if prior is None or row is None:
            continue
        published_demand = value_digest(prior) == opening
        if not published_demand and any(prior["classification"].get(kind) != row["classification"].get(kind)
                                        for kind in roles):
            continue
        review = package_semantic_review_partitions._REVIEWS[owner]
        paths = review.owned_paths
        if any("file:" + path in other["surfaces"] for namespace in (previous, rows)
               for identifier, other in namespace.items() if identifier != owner for path in paths):
            raise ValueError("PACKAGE_PARTITION_PUBLISHED_SOURCE_OWNER_DIFFERS:" + owner)
        physical = package_semantic_review_partitions._source_evidence(root, paths)
        if any(ref["sha256"] != files.get(ref["path"]) for ref in physical):
            raise ValueError("PACKAGE_PARTITION_PUBLISHED_SOURCE_DIFFERS:" + owner)
        opening_refs = prior["classification"][roles[0]]["evidence"]
        if opening_refs != physical:
            if not published_demand:
                continue
            if owner == "vstd-package-manifest-migration-controller":
                selected = {"src/verifier/runtime/package_manifest_migration.py",
                            "src/verifier/runtime/package_manifest_refresh.py"}
                pins = {path: digest for subject, path, digest in package_original_kind_catalog.scripts_examples.REVIEWED_SOURCE_PINS
                        if subject == owner}
                expected = [{"path": ref["path"], "sha256": pins.get(ref["path"], ref["sha256"])} for ref in opening_refs]
                if set(pins) != selected or physical != expected:
                    raise ValueError("PACKAGE_PARTITION_PUBLISHED_CONTROLLER_DIFFERS:" + owner)
            elif owner == "vstd-test-runtime-execution-regressions":
                normalized = [{"path": path, "sha256": _test_role_source_identity(path, (root / path).read_bytes())}
                              for path in paths]
                if value_digest(normalized) != "sha256:ce1c7cb67eb1d97b9d8de539c58183bc86bebbfc4db6292ecf846820b249e095":
                    raise ValueError("PACKAGE_PARTITION_PUBLISHED_TEST_SOURCES_DIFFER:" + owner)
            else:
                raise ValueError("PACKAGE_PARTITION_PUBLISHED_SOURCE_CHANGED:" + owner)
        old_files = {ref["path"]: ref["sha256"] for ref in opening_refs}
        prior_demand, prior_authored = _partition_facet_projection(prior, old_files, roles=roles)
        demand, authored = _partition_facet_projection(row, files, roles=roles)
        expected_prior = prior_demand if published_demand else prior_authored
        if not published_demand and any(prior["obligations"].get(k) != v for k, v in expected_prior.items()):
            continue
        if (expected_prior.keys() != demand.keys() or any(prior["obligations"].get(k) != expected_prior[k]
                or row["obligations"].get(k) not in (demand[k], authored[k]) for k in demand)):
            raise ValueError("PACKAGE_PARTITION_PUBLISHED_DEMAND_DIFFERS:" + owner)
        results[owner] = authored
    return results


def _partition_facet_projection(row, files, *, roles=None):
    """Reproduce both the review declaration and the narrower compiled demand."""
    owner = row["object_id"]
    partitions = package_semantic_review_partitions
    review = partitions._REVIEWS[owner]
    spec = partitions._SPECS[owner]
    paths = review.owned_paths
    if (row["kind"] != review.primary_kind or set(paths) != {
            surface[5:] for surface in row["surfaces"] if surface.startswith("file:")}):
        raise ValueError("PACKAGE_PARTITION_FACET_SOURCE_OWNER_DIFFERS:" + owner)
    evidence = [{"path": path, "sha256": files[path]} for path in paths]
    anchor = min(evidence, key=lambda ref: (len(ref["path"].encode("utf-8")), ref["path"]))
    declaration = partitions._declarations(spec, review)
    demand, reviewed = {}, {}
    for kind in (_PARTITION_FACET_ROLES[owner] if roles is None else roles):
        status, reason, owned = partitions._cell(spec, review, kind)
        cell = row["classification"][kind]
        if (status != "APPLIES" or tuple(owned) != paths or cell["status"] != status
                or cell["reason"] not in (reason, _compiled_classification_reason(status, reason))
                or cell["evidence"] != evidence):
            raise ValueError("PACKAGE_PARTITION_FACET_CLASSIFICATION_DIFFERS:" + owner + ":" + kind)
        for key, fields in declaration.items():
            if key.split("-", 1)[0] != kind:
                continue
            demand[key] = {"declaration": dict.fromkeys(fields, "NOT_ESTABLISHED"), "evidence": [anchor],
                           "reason": "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."}
            reviewed[key] = {"declaration": fields, "evidence": evidence, "reason": reason
                             + " This Tier-0 declaration names the reviewed exact-source boundary only; "
                               "mechanism execution, semantic truth, and Tier-1-plus fulfillment remain unestablished."}
    return demand, reviewed


def _readopt_materializer_facet_declarations(root, previous, rows, files):
    """Restore a reviewed script declaration only across its recorded source transition."""
    module = package_semantic_review_scripts
    marker = "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."
    for owner, reopenings in (
        ("vstd-self-polish-case-materializer", _CASE_MATERIALIZER_REOPENINGS),
        ("vstd-self-polish-case-materializer", _CASE_MATERIALIZER_REFERENCE_RUNTIME_SUCCESSORS),
        ("vstd-self-polish-native-case-corpus", _CASE_CORPUS_REOPENINGS),
    ):
        prior, row = previous.get(owner), rows.get(owner)
        if prior is None or row is None:
            continue
        review = module._REVIEWS[owner]
        kinds = {kind for kind, (old, new) in reopenings.items()
                 if value_digest(prior["classification"].get(kind)) == old
                 and value_digest(row["classification"].get(kind)) == new}
        if not kinds or not any(key.split("-", 1)[0] in kinds and answer.get("reason") == marker
                                for key, answer in row["obligations"].items()):
            continue
        paths = set(review.owned_paths)
        for selection in (rows, previous):
            selected = selection[owner]
            if (selected["object_id"] != owner or selected["kind"] != review.primary_kind
                    or paths != {s[5:] for s in selected["surfaces"] if s.startswith("file:")}
                    or any("file:" + p in other["surfaces"] for p in paths
                           for other_id, other in selection.items() if other_id != owner)):
                raise ValueError("PACKAGE_MATERIALIZER_DECLARATION_OWNER_DIFFERS")
        refs = module._current_evidence(root, review.owned_paths, files, object_id=owner)
        by_path = {ref["path"]: ref for ref in refs}
        declarations = module._declarations(review)
        staged = {}
        for kind in sorted(kinds):
            decision = module._explicit_decision(review, kind, by_path)
            if decision != row["classification"][kind]:
                raise ValueError("PACKAGE_MATERIALIZER_DECLARATION_SOURCE_DIFFERS:" + kind)
            old = prior["classification"][kind]
            reason = module._obligation_reason(review.profile, kind)
            names = {name for name in declarations if name.split("-", 1)[0] == kind}
            if any({n for n in obj["obligations"] if n.split("-", 1)[0] == kind} != names for obj in (prior, row)):
                raise ValueError("PACKAGE_MATERIALIZER_DECLARATION_DENOMINATOR_DIFFERS:" + kind)
            shortest = min(review.owned_paths, key=lambda p: (len(p.encode("utf-8")), p))
            for name in names:
                expected = {"reason": reason, "declaration": declarations[name], "evidence": old["evidence"]}
                authored = {**expected, "evidence": decision["evidence"]}
                demand = {"reason": marker, "declaration": dict.fromkeys(declarations[name], "NOT_ESTABLISHED"),
                          "evidence": [by_path[shortest]]}
                if prior["obligations"][name] != expected or row["obligations"][name] not in (demand, authored):
                    raise ValueError("PACKAGE_MATERIALIZER_DECLARATION_PREIMAGE_DIFFERS:" + name)
                staged[name] = deepcopy(authored)
        if module._current_evidence(root, review.owned_paths, files, object_id=owner) != refs:
            raise ValueError("PACKAGE_MATERIALIZER_DECLARATION_SOURCE_CHANGED")
        row["obligations"].update(staged)


_REVIEWED_OWNERSHIP_DECLARATION_PREIMAGES = frozenset({
    "sha256:c0a95f05ef10dc2f89f1a20a72f9c00d24e7e222597864f66a1280a9e87a7dbd",
    "sha256:90ab4dab9cfd95e13f1b3f837a3de071f1750b7506e57f9ceb3290d565520e73",
    "sha256:29130fb3d0a04dd62fc0dad2809be9eea29dcca1d767a5c2e9f80857382dd048",
    "sha256:b7a47179eabacaaab07b6d504c14f634e2970c468b0b6bab8d32f68b3b0a16a5",
    "sha256:2421d81d9f7942300311595dac8e64279efc8f12e6f97cd8272e551746a425de",
    "sha256:e0e4d7688605971bfe978b89220320686ce303a4c61e90bdff84a848e4cb4161",
    "sha256:dca254a803734de31de41570b411f7deaa01c8b8ab9f13eaa6879c20a7a7f344",
    "sha256:b3b4dfd4a63dbec4772e1e8327fa91f59ee889f43db03e9d32c8de80a4b7f0c5",
    "sha256:4564b6e6285f205cba62420120626cdccfb0e24a21613e2f4b11f7018d4353d0",
    "sha256:b992836246c267250e37cf761ceccf35e2c13e6ced146be1a8aa59e7a7dcbc9a",
    "sha256:6e070335d36837b0729a00dd0484f7bb05386756ca305d7ecdaea0d69c5a7ca3",
    "sha256:6a471371ea96091207126dd544a45c8eecae21b77f77c7aebc5bff603aaaea19",
    "sha256:b47c693d947c81c1d57d2c39c25f9953e4e273fb2cd73590ffcf41e8bf53e10f",
    "sha256:ef70e6d3e805a63569715dad9864bd83efd20070c388aa583000b10a4684665c",
    "sha256:35037c9ffbe9c42663e9f4e01653e1e1f6709d8445ac96693a824aec97475021",
    "sha256:29688c302a893bab08b6d5664e062a4fd4c29092b2a44eb08bbcc239fdb5179f",
    "sha256:23f8539f295c0559af37e962fde4b88ccebb151829d75dddc51726efa0792681",
    "sha256:e5814c970ab1acc522dbbc70929637f88470924b4dc813703c9835437c107a00",
    "sha256:1dea15c636b8f8c41982b2ab1b92c93b3ee83367dc84f57748ff23e4e73eb3e3",
    "sha256:897f3ae0a9a33a7b0cb2c147b7cea1716722c58cee8ebd49615a9175faeff177",
    "sha256:2182795c34d2e5e982217c199641e7be8a5229d5854f6e8ff7dfabaf4ab4945e",
    "sha256:2dd41e3219b6610711d40dbbf5717a492718e8197eb96c8a87dae9c7bd63abdf",
})


def _readopt_reviewed_primary_declarations(root, previous, rows, files):
    """Recover four reviewed primary declarations from the generic required-demand placeholders."""
    owners = ("vstd-invocation-ledger", "vstd-finite-record-issuance",
              "vstd-transaction-execution-coordinator", "vstd-package-semantic-ownership-policy")
    staged = {}
    for owner in owners:
        prior, row = previous.get(owner), rows.get(owner)
        if prior is None or row is None:
            continue
        kind = _REVIEWED_PRIMARY_TRANSITIONS[owner][0]
        _, _, successor, _ = _selected_primary_transition(owner, prior["classification"][kind], files)
        keys = sorted(key for key in prior["obligations"] if key.startswith(kind + "-"))
        marker = "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."
        reviewed_ownership = (owner == "vstd-package-semantic-ownership-policy"
                              and value_digest(prior["classification"][kind]) in _REVIEWED_OWNERSHIP_DECLARATION_PREIMAGES)
        if not keys or (not reviewed_ownership and not any(
                prior["obligations"][key].get("reason") == marker for key in keys)):
            continue
        if kind == "POLICY":
            module = package_semantic_review_admission
            review = module._verified_reviews(module._read_sources(root))[owner]
            declared = module._shared._declarations(review)
            reason = module._obligation_reason(owner, review, kind)
        elif kind == "LEDGER":
            module = package_namespace_review
            review = module._REVIEWS[owner]
            declared = review.declarations
            reason = module._obligation_reason(review, kind)
            module._require_dependency_evidence(root, review, files, object_id=owner)
        else:
            module = package_semantic_review_operations
            review = module._REVIEWS[owner]
            declared = module._declarations(review)
            reason = module._obligation_reason(review.profile, kind)
        paths = review.owned_paths
        if (row["kind"] != kind or set(paths) != {s[5:] for s in row["surfaces"] if s.startswith("file:")}
                or any("file:" + path in other["surfaces"] for path in paths
                       for other_id, other in rows.items() if other_id != owner)):
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_DECLARATION_OWNER_DIFFERS:" + owner)
        evidence = package_namespace_review._current_evidence(root, paths, files, object_id=owner)
        decision = _produce_reviewed_primary(root, rows, files, owner, kind, paths)
        if value_digest(decision) != successor:
            continue
        compact = {**decision, "reason": _compiled_classification_reason(decision["status"], decision["reason"])}
        if row["classification"].get(kind) not in (decision, compact):
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_DECLARATION_CLASSIFICATION_DIFFERS:" + owner)
        fields = {key: value for key, value in declared.items() if key.startswith(kind + "-")}
        if set(fields) != set(keys) or review.role_paths[kind] != paths:
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_DECLARATION_DENOMINATOR_DIFFERS:" + owner)
        path = min(paths, key=lambda p: (len(p.encode("utf-8")), p))
        old_refs = [ref for ref in prior["classification"][kind]["evidence"] if ref["path"] == path]
        if len(old_refs) != 1:
            raise ValueError("PACKAGE_MIGRATION_PRIMARY_DECLARATION_PRIOR_SOURCE_DIFFERS:" + owner)
        for key, declaration in fields.items():
            placeholder = {"declaration": dict.fromkeys(declaration, "NOT_ESTABLISHED"),
                           "evidence": old_refs, "reason": marker}
            current = {**placeholder, "evidence": [{"path": path, "sha256": files[path]}]}
            authored = {"declaration": dict(declaration), "reason": reason, "evidence": deepcopy(evidence)}
            prior_binding = ({**authored, "evidence": prior["classification"][kind]["evidence"]}
                             if reviewed_ownership else placeholder)
            if prior["obligations"][key] != prior_binding or row["obligations"].get(key) not in (current, authored):
                raise ValueError("PACKAGE_MIGRATION_PRIMARY_DECLARATION_PREIMAGE_DIFFERS:" + owner + ":" + key)
            staged[owner, key] = authored
    for (owner, key), binding in staged.items():
        rows[owner]["obligations"][key] = binding


def _partition_reviewed_source_successor(root, prior, row, files):
    """Recognize two four-file source reviews whose changed bytes have independent qualified pins."""
    controller = "vstd-package-manifest-migration-controller"
    documents = "vstd-documentation-derived-metadata"
    owner = row.get("object_id")
    if owner not in (controller, documents) or prior.get("object_id") != owner:
        return False
    if owner == controller:
        expected_before = ("sha256:daa1c308a7220aad6dc62d9e656ae24f232454211075e7f70ab7bd3016005815",
                           "sha256:c338efb7c8176496ec1ced978cb9f941c61ff53a42f9ebb907b9364d41c7735e",
                           "sha256:b6c6d5a90a701dd8bdfcefd58c42c282981683162263e89cfbd6060e047d3721",
                           "sha256:6b76e5eb2cfa79ec04baf3a37c25d2e4264020db6cbe0b89e40134e62e36f893",
                           "sha256:97935f9f6401a0cc445c2adb429433e6910034a5f19ae41bfb9dd99184d601f1",
                           "sha256:485c89cf83af4bb56cff9eee110d1ac0e5aca7d5bebf6ed92e63875d0e714541",
                           "sha256:5711f82bbcf25bf664ee287e88b1c829af1207044fb5ae213dc1c0219cfc58a5",
                           "sha256:d754c7729cfd916185a2b7405ebc1eefc4582a29ade731f9bef97a01d714e2d4",
                           "sha256:e29897800571f1a0450600ad5bebe82fa03b24288529446577a3ecd62063bdc9",
                           "sha256:8f28a7640207f48ba4dd1195d75699315be9ffcc9fdb22daadc680e70fa0b799",
                           "sha256:d12404c84b39e8ae46ca486b4cd7a857efc041fe50933a07d01eca4445ba8196",
                           "sha256:ca46712ae02919d8e94e5628625b9fd703c7cc39b5202b7b92aaa10199f7d832",
                           "sha256:b973cbb690d92f042befcf315e869b334efa775d15e1f75f6d88e8e927ab21c4",
                           "sha256:c73d5ea0aa565674ea479db51834f82ba9a7407edc65c8637b1c741ebb99f174",
                           "sha256:bcc2517e60fd183970e048abd8d19356eb1e800a28eb8cf077dfa3b3a8b1ee37",
                           "sha256:364dff7f32c3ffb54e995a40405a3a15479da7fbe0386e8a0c553c4fd4471b63",
                           "sha256:b059e2abbf7b549f1ec9f966f6fbacfa1c8df25e17260bc3fbe51af730f649af",
                           "sha256:68682cd43b1cd06218aa4406fab5ac094909df93c98ef0367fc81332725d78c4",
                           "sha256:613462b1f2b8c71d6f4a107a51934902a97b6f19fc379bf498c0b086ef050b36",
                           "sha256:506e9af1a1c1b2712e1b3e8301024f96d1d4357e82f3c630615914d81dbe6c29",
                           "sha256:e96a37a34422b53841990f7f527060c0992114962e4289ec77649fdae10bd024",
                           "sha256:bc43b19a70a7f53be219c8862ac0920dcec979e03e9e63a94a70e723f1389c4a",
                           "sha256:270a1c1554289286b50ac5486856274c34cbbece2acc2ee8c54c06b3b89b92f0",
                           "sha256:9bdaf3619dff93d053ca5f8db87875c67df40d3f1351037a1a2f3991512724b4",
                           "sha256:2dd1cc673698dcf6d404c4486381bafa318fb0936d8a929a769459a86509a96e",
                           "sha256:d301741ba3ebad7cf68875b11c6fd997fae8b85277c5e85fc55300b79dd37218",
                           "sha256:31dfe1f82be776bb6a62abb17520a1fde2fbd41cd95514e4140cc221e1f32b52",
                           "sha256:d9b0656f232eb8514ab8b7ecb8fc284fac7fa87f80ff665c1d38300d9b843f40",
                           "sha256:de4d07202d04f8f7dad6a65a9b377d1a885b0b62d54b1ca5275e99e4b1250719",
                           "sha256:aea9f09c6bdcbefb3287b0fadbcc0c11a5f0a1b710837cc248b51d6a4e27e754",
                           "sha256:ad4a5503621e0bb396f383cfd42c2c5a0473ae0add71656f5f6d3ddc1fe9781b",
                           "sha256:5654bb2a35f5a96546bb8521422fcfeacdc705ac69bb692d9fcce90de46695c2",
                           "sha256:d8eca15fdea422dba361de81aff8a7a17b6da9c8f94789fecaab60847c1852df",
                           "sha256:3508b048a0d771b7a62f70463ddc3ffbf2541a446d6f0cf0cb1f34223015ea15",
                           "sha256:81d9c7f2cf9f408abd62cfbb8619b2c853021f50690291c165fcf7f0e0ea1ba0",
                           "sha256:c6898c612258c0356c9d93246ccba5c55caa664f21838bd50c8e5ebca7af08a4")
        selected = {"src/verifier/runtime/package_manifest_migration.py",
                    "src/verifier/runtime/package_manifest_refresh.py"}
        pins = {path: digest for subject, path, digest in package_original_kind_catalog.scripts_examples.REVIEWED_SOURCE_PINS
                if subject == owner}
    else:
        expected_before = ("sha256:18f5eb2eccd474da472ff8f1566e491994bc588e2153984d9f44b0dac5a48f2c",
                           "sha256:0a34faae9be2e147c7d593bab9314e0e140a58d84a00f95345a6b3fcbc8e81b9",
                           "sha256:021b65f07fb580956035a24006fa8cb90633528265e20e69afeac748a84d31a9",
                           "sha256:18a0e02a323b06fd969dd2dc91a1d5f96703a0a90e0e1d47919e199652a479cd",
                           "sha256:a9ebb37b06c1be5804beb65dd20f6e3ab77f57a1e457ff8f3f9fcfe01887144d")
        selected = {"docs/PR_SOURCE_FEATURES.json", "docs/PR_SOURCE_FEATURES.part-02.json"}
        catalog = package_original_kind_catalog.repository_assets
        all_pins = catalog._document_policy_record(catalog._SOURCE_INVENTORY_SCOPE)["pins"]
        pins = {path: all_pins[path] for path in selected}
    before = prior["classification"]["ACTUATOR"]["evidence"]
    if value_digest(before) not in expected_before or set(pins) != selected:
        return False
    projected = [{"path": ref["path"], "sha256": pins.get(ref["path"], ref["sha256"])} for ref in before]
    if row["classification"]["ACTUATOR"]["evidence"] != projected:
        return False
    return all(files.get(ref["path"]) == ref["sha256"] for ref in projected)


def _readopt_partition_facet_declarations(root, previous, rows, files, *, owners=None):
    """Keep generated demand and independently authored source declarations distinct."""
    staged = {}
    for owner in _PARTITION_FACET_ROLES if owners is None else owners:
        prior, row = previous.get(owner), rows.get(owner)
        if prior is None or row is None:
            continue
        keys = tuple(key for key in prior["obligations"] if key.split("-", 1)[0] in _PARTITION_FACET_ROLES[owner])
        # A populated prior answer outside this demand/review transition keeps
        # its existing migration rules. The earlier full review can be replayed.
        runtime_tests = owner == "vstd-test-runtime-execution-regressions"
        new_review = owner in _DISPATCH_TEST_FACET_BASES and value_digest(
            prior["classification"]["ACTUATOR"]["evidence"]) in (
                _DISPATCH_TEST_FACET_BASES[owner], _INSTALLED_TEST_FACET_BASES.get(owner),
                _FIXTURE_RECOVERY_TEST_FACET_BASES.get(owner), _PUBLISHED_MARKER_TEST_FACET_BASES.get(owner),
                _PEER_RECOVERY_TEST_FACET_BASES.get(owner), _PARTITION_SUCCESSOR_TEST_FACET_BASES.get(owner),
                _WAVE1_TEST_FACET_BASES.get(owner), _WAVE2A_TEST_FACET_BASES.get(owner),
                _WAVE3_TEST_FACET_BASES.get(owner), _WAVE4_TEST_FACET_BASES.get(owner),
                _WORKER_LEDGER_TEST_FACET_BASES.get(owner), _DOCUMENTARY_TEST_FACET_BASES.get(owner))
        if owner == "vstd-test-runtime-execution-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:2e76706f8f33b19865d115d61f2cf72eecfdf8300f122130b858ebf56f75a185"
        if owner == "vstd-test-runtime-execution-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:e410629813a196f40d3b036403df6f71962e07592f4ba2ebdfc45e18eeffc420"
        if owner == "vstd-test-namespace-admission-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:adb9d9518b5c26e01f75cf356f16a39381a236ffba04f9474d158a2d1694174a"
        if owner == "vstd-test-runtime-execution-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:ce426a5ffec95dbdbd716d168e80041dc0d185928fdeaebfa8f316ca73ee897f"
        if owner == "vstd-test-namespace-admission-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:402d50e05c8e2cc4acf5954be0facdad9d1e6d9c27e7237e11ed40313c3d120f"
        if owner in _WORKFLOW_TEST_VERIFIER_SOURCES:
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:235b4dfaa3504b90b29e8d9202f3e296d044251794471ac71ace547cab4b1845"
        if owner == "vstd-test-namespace-admission-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) in (
                "sha256:4b2bddb9a2bf293492de6db7b53cfedffe24c3b195feb0edfa70215c5e9ae623",
                "sha256:b07e0ff1d2768be0467a9e318ba56f751672707944a577c64989abe22a09bcca",
                "sha256:0cab1027ac5d3917cc4d278152c0097dfcd83afee43416d3e5611e34bc779111",
                "sha256:d7904ce26bb9d59edd9dbad379350bc8b8c3e9bc02be47f04528254be3808879",
                "sha256:62e4a35ab6029aba9e8160c2bed34cf0b0ac73b9ba2febe348601f9fa4dce369",
                "sha256:47a13f9c75b00b73b35af54542a3989145c1f5ea8fc4910c227f64e0844bb721",
                "sha256:77a9a123e7b807cfb4c46b601bf8d0fc94148786fcf1097c6ec92e500c6bc443",
                "sha256:72d99ef9cbda56309cb2429be0a2a8d99c60d82ca31145e7a60fd69ec64e9d9f",
                "sha256:1b0180a4c36cb7b2c6ed8a40fca9475013f22455762c336b90ee94d4fa5ae177",
                "sha256:0ca660806c08d730adbe3a9ef9d64ad4c6953a0266c0e8cb728dc5e20b1fc5b6",
                "sha256:51550a6bd5dc8e1b1ff540cdf136492ae4dbd0737907a7b1992521d1d1d338ee",
                "sha256:8bac71cd656edc3ee277477828161fc8e67e30f25b58cb5d349f7e03c30c2f39",
                "sha256:d776dbc6ba05a45231eed1b1daff37fbd99dcd8c1ee76a3bec7b1240865dcb72",
                "sha256:ea0f3e93307cea69ac2fcc5a04ce1f93216964d9fd6ad3826af7ea780ad7e01b",
                "sha256:5db023df7dc2c09b000bcd96fed2af1d1117dca03eea633a118b77ad76320971",
                "sha256:065ab243008c82a5b61f10140eff38bd59d1c69507bc87bd04d1a3cf8ce8cb9f",
                "sha256:f5da7ab678041ff517105b7728a3b16b27a9d3444ec1fa05fcf11c3fec8fd127",
                "sha256:69ed07bb851e0a0c0d0e01cff5211e432ae30083e6bee5577fc7ba4ff2638af4",
                "sha256:e9efb10b426203ec22bbf0595c70da12fa4907b19fc3b3142aaa50e07d634d01",
                "sha256:71bb37d7a832f7763a43bb07ee517d998ac26faf1e89e9b5c88d86421008e2a0",
                "sha256:cb8f29d6f9b7b3e6b2f035bbaca67145bf921817affcee8005ed217b478f1d5c",
                "sha256:6e971e1967ab1d3f8b18812937eadda5dc28dd9937b6290f4148350893aa0e8f",
                "sha256:e8f44f5edc3f7f2bfdf5f0eca5ea8e7c7c2a658b8cd2ece5b5b1a22f9fd3962d")
        if owner in _RECHECK_TEST_VERIFIER_SOURCES:
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:780434a67c90c49a44cbf391115f97b15e62f22008aaf1958aeecedb8f6ee974"
        if owner == "vstd-test-runtime-execution-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:d59aaf666d8e0769573be195b4557c5182acc8a72054d6e6dd94d8ec431fa014"
        if owner == "vstd-test-polish-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:f8196a3cfff9bdf456f15cbc1444d50cec05d6d8a81b7b5b60e08caca7bee670"
        if owner == "vstd-test-release-publication-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) in (
                "sha256:1919a94942bc7c2ed489bcd7c9e2ddf2e34ea3c3d35748149e636bcfa23b774e",
                "sha256:5c5599206199ffe503ccc56af7207441c6d909b86ba893d74c2de0e9a7750297",
            )
        if owner == "vstd-test-governance-authority-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:fac6673e664af691a4b5c593bb85f41b2ef3eab4df6c0d371045ddd4dda7fce4"
        # Agent update (Claude, 2026-12-27), not yet read by Tyler: the literal-name helper
        # edits in one governance test and one runtime test (see _WRITE_BOUND_TEST_ROLE_PRIORS).
        if owner == "vstd-test-governance-authority-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:299898937ba43b768a2079ae7b83d928dababf6c85645d107691d270b68bb6b1"
        if runtime_tests:
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:a738a2c8ee0ff87f70e6e9f21cfea9138bd82f2718a68ca5ec65142f2952273e"
        if owner == "vstd-test-fixture-harness":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) in (
                "sha256:cbd46713cc460c7c4147d3ecdd1623f01df6b937da7e214a2c46ec033112a2f4",
                # The manifest bound to the commit that preceded content-bound manifests.
                "sha256:1eeb53aea98f61f5f1e546eecb271d8fc3d8145746d65502194b96af7c8b27bc")
        if owner == "vstd-test-namespace-admission-regressions":
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == (
                "sha256:5ca487d7c1b3b9523b2c2d9d88148e5e6ef432d69edfc7fa02ebb2cbf9a035a4")
        if owner == "vstd-test-namespace-admission-regressions":
            # The content-bound manifest (adeebb95) before the fixture test's
            # current-source-rows constant followed the Tier 4 source route.
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == (
                "sha256:d09697d8e5f9eee8acb1bc56f6b26f138b3f85c98fa20c4461e5fdb9452167fa")
        if owner in _DOT_TEST_FACET_BASES:
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == _DOT_TEST_FACET_BASES[owner]
        if runtime_tests:
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:d0b286339ad38c072068f68c16d303e669fa77f18a2413997a86a3ac657abfb3"
        if runtime_tests:
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:cf441b7ec86b4ac1e63913e275be9110c2af89e09e8152037a68bb5cd290de56"
        if runtime_tests:
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == "sha256:1b8ab2ce6d2da5932af4ace18a478aaca1eddd41a65754ca37620e0d90a49042"
        if runtime_tests:
            # The worker authority test follows the installed observation verifier
            # with all prior authority and source substitution controls intact.
            new_review |= value_digest(prior["classification"]["ACTUATOR"]["evidence"]) == (
                "sha256:cbf7f66404637dc5faebda923777965bfc20db5d0be32dec768c75cc2a8ae19c"
            )
        if runtime_tests and not new_review:
            # The ledger test gained only exact selection and declaration-replay controls.
            # Bind both 61-file review inventories before admitting any of its 21 answers.
            old_basis = prior["classification"]["ACTUATOR"]["evidence"]
            new_basis = row["classification"]["ACTUATOR"]["evidence"]
            if value_digest(old_basis) != "sha256:0ca8159995a798c72844546acdb85eac736b8474bcf5882148a221b8a7d88e19":
                continue
            if value_digest(new_basis) != "sha256:5e68b94d7aac7c863e58aa30f8775c836398a67ca3ed5ccfb879ea681aff769f":
                continue
        prior_authored = runtime_tests or _partition_reviewed_source_successor(root, prior, row, files)
        if owner in _DOCUMENT_FACET_SOURCE_REVIEWS:
            sources = tuple(value_digest(item["classification"]["POLICY"]["evidence"]) for item in (prior, row))
            prior_authored = sources in _DOCUMENT_FACET_SOURCE_REVIEWS[owner]
            if owner in ("vstd-repository-admission-assets", "vstd-repository-release-procedure-policy",
                         "vstd-package-self-polish-assets") and not prior_authored:
                continue
        if owner == "vstd-public-source-policy-gates":
            old_ev = prior["classification"]["ACTUATOR"]["evidence"]
            new_ev = row["classification"]["ACTUATOR"]["evidence"]
            old_map = {ref["path"]: ref["sha256"] for ref in old_ev}
            new_map = {ref["path"]: ref["sha256"] for ref in new_ev}
            changed = {path: new_map[path] for path in old_map if old_map[path] != new_map.get(path)}
            prior_authored = (
                value_digest(prior["classification"].get("VERIFIER"))
                == "sha256:1a658f613d67719a06b3967785998a0e1a61ddd1f771df63cfdb7b8029cd1680"
                and value_digest(old_ev) == "sha256:c75ef6d05eb85ee5960f7c03acab1c5de866ec788160f1fa1858c98098eb5307"
                and old_map.keys() == new_map.keys()
                and changed == {"scripts/check_acronyms.py": "sha256:71508ccc37351fe079368c3574f6721a2ba524492a73787741b0f5488321777b"}
                and files.get("scripts/check_acronyms.py") == "sha256:71508ccc37351fe079368c3574f6721a2ba524492a73787741b0f5488321777b"
            )
            if not prior_authored:
                continue
        if new_review or owner in _TEST_FACET_REVIEWED_BASES:
            prior_evidence = prior["classification"]["ACTUATOR"]["evidence"]
            current_evidence = row["classification"]["ACTUATOR"]["evidence"]
            old_paths = {ref["path"]: ref["sha256"] for ref in prior_evidence}
            new_paths = {ref["path"]: ref["sha256"] for ref in current_evidence}
            changed = {path for path in old_paths if old_paths[path] != new_paths.get(path)}
            if new_review:
                primary = prior["kind"]
                successors = _reviewed_test_primary_sources(owner, primary, value_digest(prior["classification"][primary]), changed)
            else:
                _, successors = _TEST_VERIFIER_REVIEWED_SUCCESSORS[owner]
            prior_authored = bool(successors and (new_review or value_digest(prior_evidence) == _TEST_FACET_REVIEWED_BASES[owner])
                                  and old_paths.keys() == new_paths.keys() and changed == set(successors)
                                  and all(_test_role_source_identity(path, (root / path).read_bytes()) == expected
                                          for path, expected in successors.items()))
        if owner in ("vstd-test-current-object-regressions", "vstd-test-governance-authority-regressions",
                     "vstd-test-fixture-harness") and not prior_authored:
            continue
        if not prior_authored and (not keys or not all(prior["obligations"][key]["reason"] == "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."
                                 for key in keys)):
            continue
        review = package_semantic_review_partitions._REVIEWS[owner]
        current_files = package_semantic_review_partitions._source_evidence(root, review.owned_paths)
        if current_files != [{"path": path, "sha256": files[path]} for path in review.owned_paths]:
            raise ValueError("PACKAGE_PARTITION_FACET_PHYSICAL_SOURCE_DIFFERS:" + owner)
        prior_files = {ref["path"]: ref["sha256"] for kind in _PARTITION_FACET_ROLES[owner]
                       for ref in prior["classification"][kind]["evidence"]}
        prior_demand, prior_review = _partition_facet_projection(prior, prior_files)
        prior_bindings = prior_review if prior_authored else prior_demand
        demand, reviewed = _partition_facet_projection(row, files)
        if set(keys) != set(reviewed):
            raise ValueError("PACKAGE_PARTITION_FACET_DENOMINATOR_DIFFERS:" + owner)
        # The prior reference is anchored to its own preimage. Current demand
        # must bind current bytes; equality of role names alone grants nothing.
        for key in keys:
            old = prior["obligations"][key]
            expected = demand[key]
            if old != prior_bindings[key] or row["obligations"].get(key) not in (expected, reviewed[key]):
                raise ValueError("PACKAGE_PARTITION_FACET_PREIMAGE_DIFFERS:" + owner + ":" + key)
        if package_semantic_review_partitions._source_evidence(root, review.owned_paths) != current_files:
            raise ValueError("PACKAGE_PARTITION_FACET_PHYSICAL_SOURCE_CHANGED:" + owner)
        staged[owner] = reviewed
    for owner, bindings in staged.items():
        rows[owner]["obligations"].update({key: deepcopy(value) for key, value in bindings.items()})


def _replay_prdel_partition_opening(root, rows, previous, files):
    """Rebuild the partition answers for the exact reopened profile selection."""
    provider = package_original_kind_catalog.repository_assets
    owner = provider._PRDEL_PROFILE_OWNER
    prior, row = previous.get(owner), rows.get(owner)
    if value_digest(row) != "sha256:67962bb7c7ddaa7db055db4712b71311f508d35927d762316bba5e52beb3615c":
        return None
    if value_digest(prior) != "sha256:520cc20928346a37d7b31420519ae57d49b3444720b3d899afab1630eb5e05c1":
        raise ValueError("PACKAGE_PRDEL_PARTITION_PREDECESSOR_DIFFERS")
    partitions = package_semantic_review_partitions
    spec, review = partitions._SPECS[owner], partitions._REVIEWS[owner]
    record = provider._DOCUMENT_POLICY_CASES[provider._PRDEL_PROFILE_SCOPE]
    paths = review.owned_paths
    if (set(paths) != set(record["owned"][owner])
            or any(set(paths).intersection(partitions._shared._owned_file_paths(other))
                   for identifier, other in rows.items() if identifier != owner)):
        raise ValueError("PACKAGE_PRDEL_PARTITION_OWNERSHIP_DIFFERS")
    evidence = partitions._shared._current_evidence(root, paths, files, object_id=owner)
    by_path = {ref["path"]: ref for ref in evidence}
    opening = {**row, "classification": dict(prior["classification"]), "obligations": {}}
    for kind in set(opening["classification"]) - set(record["role_boundaries"]):
        status, reason, selected = partitions._cell(spec, review, kind)
        opening["classification"][kind] = {
            "status": status, "reason": _compiled_classification_reason(status, reason),
            "evidence": [by_path[path] for path in selected],
        }
    for name, declaration in partitions._declarations(spec, review).items():
        kind = name.split("-", 1)[0]
        opening["obligations"][name] = {
            "declaration": dict(declaration), "evidence": evidence,
            "reason": partitions._reason(spec, review, kind) + _PACKAGE_REVIEW_OBLIGATION_SUFFIXES[partitions],
        }
    if (value_digest(opening) != record["owner_shapes"][owner]["before"]
            or partitions._source_evidence(root, paths) != evidence):
        raise ValueError("PACKAGE_PRDEL_PARTITION_REPLAY_DIFFERS")
    return opening



def _readopt_self_polish_source_roles(root, previous, rows, files, gaps, reviewed):
    """Restore self-polish registry and tier-controller roles across reviewed source deltas."""
    family = package_semantic_review_self_polish
    suffix = _PACKAGE_REVIEW_OBLIGATION_SUFFIXES[family]
    review_doc = family.review_document()
    plans = []
    for owner in ("vstd-self-polish-native-case-registry", "vstd-self-polish-tier-controller"):
        prior, row = previous.get(owner), rows.get(owner)
        review = review_doc.get(owner)
        if prior is None or row is None or review is None:
            continue
        owned_paths = set(review["owned_paths"])
        if (any(obj.get("object_id") != owner or obj.get("kind") != review["primary_kind"]
                or {s[5:] for s in obj["surfaces"] if s.startswith("file:")} != owned_paths
                for obj in (prior, row))
                or any("file:" + path in other["surfaces"] for oid, other in rows.items()
                       if oid != owner for path in owned_paths)):
            raise ValueError("PACKAGE_SELF_POLISH_ROLE_OWNER_DIFFERS:" + owner)
        for kind in review["classification"]:
            pair = _SELF_POLISH_ROLE_REOPENINGS.get((owner, kind))
            if pair is None:
                continue
            selected = [gap for gap in gaps if gap["object_id"] == owner and kind in gap["classifications"]]
            if not selected:
                continue
            old = prior["classification"][kind]
            if value_digest(old) != pair[0]:
                continue
            changed = {ref["path"] for ref in old["evidence"] if files.get(ref["path"]) != ref["sha256"]}
            markers = [{"status": "UNRESOLVED", "evidence": [], "reason":
                        f"Reopened: the semantics of {path} changed after this answer was reviewed, "
                        "so it is not inherited and must be reviewed again."} for path in changed]
            if (not changed or {gap["path"] for gap in selected} != changed
                    or any((gap["stage"], gap["gap"]) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
                           for gap in selected)
                    or row["classification"].get(kind) not in markers):
                continue
            proof = _canonical_review_selection(
                root, {**row, "classification": {}, "obligations": {}},
                files, family, kind, "PACKAGE_SELF_POLISH_SOURCE_ROLE", refresh_reviewed=True,
            )
            decision = proof["decision"]
            compiled = {**decision, "reason": _compiled_classification_reason(decision["status"], decision["reason"])}
            if (compiled["status"] != "APPLIES" or value_digest(compiled) != pair[1]
                    or old != {**compiled, "evidence": old["evidence"]}):
                raise ValueError("PACKAGE_SELF_POLISH_ROLE_REPLAY_DIFFERS:" + owner + ":" + kind)
            bindings = {}
            for name, answer in proof["bindings"].items():
                expected_binding = {**answer, "reason": decision["reason"] + suffix}
                prior_binding = {**expected_binding, "evidence": old["evidence"]}
                blank = {"reason": "", "evidence": [], "declaration": dict.fromkeys(answer["declaration"], "")}
                if (prior["obligations"].get(name) != prior_binding or row["obligations"].get(name) != blank
                        or not any(name in gap["obligations"] for gap in selected)):
                    raise ValueError("PACKAGE_SELF_POLISH_DECLARATION_REOPENING_DIFFERS:" + owner + ":" + name)
                bindings[name] = expected_binding
            plans.append((row, owner, kind, compiled, bindings, selected))
    for row, owner, kind, compiled, bindings, selected in plans:
        row["classification"][kind] = compiled
        row["obligations"].update(deepcopy(bindings))
        _remember_reviewed_classification(reviewed, owner, kind, compiled, "self-polish source review")
        for gap in selected:
            gap["classifications"].remove(kind)
            gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})
            renewed = set(gap["obligations"]).intersection(bindings)
            gap["obligations"] = sorted(set(gap["obligations"]) - renewed)
            gap["readopted_obligations"] = sorted(set(gap.get("readopted_obligations", ())) | renewed)


def _readopt_partition_denial_rebindings(root, previous, rows, files, gaps, reviewed):
    """Restore partition cells and authored declarations when only the owned source digest changed."""
    partitions = package_semantic_review_partitions

    def _readopt_app_req():
        owner = "vstd-application-requirements-compiler"
        path = "src/verifier/domains/contracts/application_requirements.py"
        expected_sha = "sha256:b2b99d4381c03ed723a49c37867e3bb49ab7f86964bbaec6815061ec77a2ce49"
        prior, row = previous.get(owner), rows.get(owner)
        if prior is None or row is None:
            return
        if (value_digest(prior["classification"].get("VERIFIER"))
                != "sha256:c0ad93c9ec4f45e68be1f748c7968414435dc6e805d62c5efdbe9592a1839d6c"):
            return
        if files.get(path) != expected_sha or bytes_digest((root / path).read_bytes()) != expected_sha:
            return
        spec, review = partitions._SPECS[owner], partitions._REVIEWS[owner]
        owned = set(review.owned_paths)
        if (owned != {path} or prior.get("object_id") != owner or row.get("object_id") != owner
                or prior.get("kind") != review.primary_kind or row.get("kind") != review.primary_kind
                or any({s[5:] for s in item["surfaces"] if s.startswith("file:")} != owned for item in (prior, row))
                or any("file:" + path in other["surfaces"] for oid, other in rows.items() if oid != owner)):
            raise ValueError("PACKAGE_PARTITION_DENIAL_OWNER_DIFFERS:" + owner)
        physical = partitions._source_evidence(root, review.owned_paths)
        if physical != [{"path": path, "sha256": expected_sha}]:
            raise ValueError("PACKAGE_PARTITION_DENIAL_SOURCE_DIFFERS:" + owner)
        refs = {ref["path"]: ref for ref in physical}
        reopened = {"status": "UNRESOLVED", "evidence": [], "reason":
            f"Reopened: the semantics of {path} changed after this answer was reviewed, "
            "so it is not inherited and must be reviewed again."}
        selected = [gap for gap in gaps if gap["object_id"] == owner and gap["path"] == path
                    and (gap["stage"], gap["gap"]) == ("source_semantics", "SOURCE_SEMANTICS_CHANGED")]
        if len(selected) != 1:
            return
        gap = selected[0]
        covered = set(gap["classifications"]) | set(gap.get("readopted_classifications", ()))
        if not set(partitions.REVIEW_KINDS) <= covered:
            return
        plans = []
        for kind in partitions.REVIEW_KINDS:
            status, reason, ref_paths = partitions._cell(spec, review, kind)
            expected = {"status": status, "reason": _compiled_classification_reason(status, reason),
                        "evidence": [refs[p] for p in ref_paths]}
            raw_expected = {"status": status, "reason": reason,
                            "evidence": [refs[p] for p in ref_paths]}
            if row["classification"].get(kind) not in (reopened, raw_expected, expected):
                return
            old = prior["classification"][kind]
            if status not in ("APPLIES", "DOES_NOT_APPLY") or old != {**expected, "evidence": old["evidence"]}:
                return
            plans.append((kind, expected))
        preview_row = {**row, "classification": {**row["classification"], **dict(plans)}}
        _, authored_obs = _partition_facet_projection(preview_row, files, roles=("MEASUREMENT", "POLICY", "SENSOR"))
        if not set(authored_obs) <= set(gap["obligations"]):
            raise ValueError("PACKAGE_PARTITION_OBLIGATION_REBINDING_DIFFERS:" + owner)
        for key, val in authored_obs.items():
            prior_ob = prior["obligations"].get(key)
            blank_ob = {"reason": "", "evidence": [], "declaration": dict.fromkeys(val["declaration"], "")}
            if (type(prior_ob) is not dict
                    or prior_ob != {**val, "evidence": prior_ob.get("evidence")}
                    or row["obligations"].get(key) != blank_ob):
                raise ValueError("PACKAGE_PARTITION_OBLIGATION_REBINDING_DIFFERS:" + owner)
        for kind, expected in plans:
            row["classification"][kind] = expected
            _remember_reviewed_classification(reviewed, owner, kind, expected, "partition denial review")
        row["obligations"].update(deepcopy(authored_obs))
        gap["classifications"] = sorted(set(gap["classifications"]) - set(partitions.REVIEW_KINDS))
        gap["readopted_classifications"] = sorted(set(gap.get("readopted_classifications", ())) | set(partitions.REVIEW_KINDS))
        gap["obligations"] = sorted(set(gap["obligations"]) - set(authored_obs))
        gap["readopted_obligations"] = sorted(set(gap.get("readopted_obligations", ())) | set(authored_obs))

    def _readopt_rel_proc_sensor():
        rel_owner = "vstd-repository-release-procedure-policy"
        rel_time_sha = "sha256:5dee7e5f8a31e5bdd386bdf1cf8ae2365d6ba6a7e7eee3ff4c3bb602c9ea331f"
        rel_rel_sha = "sha256:46eb8c47e8d2c7582df3ecc3de9481d16373c09f4dbcb884532ccd9b7c3ce815"
        rel_prior, rel_row = previous.get(rel_owner), rows.get(rel_owner)
        if not (rel_prior is not None and rel_row is not None
                and files.get("TIME.md") == bytes_digest((root / "TIME.md").read_bytes()) == rel_time_sha
                and files.get("RELEASING.md") == bytes_digest((root / "RELEASING.md").read_bytes()) == rel_rel_sha):
            return
        rel_spec, rel_rev = partitions._SPECS[rel_owner], partitions._REVIEWS[rel_owner]
        rel_owned = set(rel_rev.owned_paths)
        if (rel_owned != {"RELEASING.md", "TIME.md"} or rel_prior.get("object_id") != rel_owner
                or rel_row.get("object_id") != rel_owner or rel_prior.get("kind") != rel_rev.primary_kind
                or rel_row.get("kind") != rel_rev.primary_kind
                or any({s[5:] for s in item["surfaces"] if s.startswith("file:")} != rel_owned
                       for item in (rel_prior, rel_row))
                or any("file:" + p in other["surfaces"] for oid, other in rows.items()
                       if oid != rel_owner for p in rel_owned)):
            raise ValueError("PACKAGE_PARTITION_DENIAL_OWNER_DIFFERS:" + rel_owner)
        rel_physical = partitions._source_evidence(root, rel_rev.owned_paths)
        if rel_physical != [{"path": "RELEASING.md", "sha256": rel_rel_sha},
                            {"path": "TIME.md", "sha256": rel_time_sha}]:
            raise ValueError("PACKAGE_PARTITION_DENIAL_SOURCE_DIFFERS:" + rel_owner)
        rel_refs = {ref["path"]: ref for ref in rel_physical}
        rel_reopened = {"status": "UNRESOLVED", "evidence": [], "reason":
            "Reopened: the semantics of TIME.md changed after this answer was reviewed, "
            "so it is not inherited and must be reviewed again."}
        rel_selected = [g for g in gaps if g["object_id"] == rel_owner and g["path"] == "TIME.md"
                        and (g["stage"], g["gap"]) == ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
                        and "SENSOR" in g["classifications"]]
        if len(rel_selected) == 1 and rel_row["classification"].get("SENSOR") == rel_reopened:
            st, rsn, ref_paths = partitions._cell(rel_spec, rel_rev, "SENSOR")
            rel_expected = {"status": st, "reason": _compiled_classification_reason(st, rsn),
                            "evidence": [rel_refs[p] for p in ref_paths]}
            rel_old = rel_prior["classification"].get("SENSOR")
            if st == "DOES_NOT_APPLY" and type(rel_old) is dict and rel_old == {
                    **rel_expected, "evidence": rel_old.get("evidence")}:
                rel_row["classification"]["SENSOR"] = rel_expected
                _remember_reviewed_classification(reviewed, rel_owner, "SENSOR", rel_expected, "partition denial review")
                rel_gap = rel_selected[0]
                rel_gap["classifications"] = sorted(set(rel_gap["classifications"]) - {"SENSOR"})
                rel_gap["readopted_classifications"] = sorted(
                    set(rel_gap.get("readopted_classifications", ())) | {"SENSOR"})

    _readopt_app_req()
    _readopt_rel_proc_sensor()


_POLISH_FINDINGS_PROJECTION_PATH = "src/verifier/runtime/polish_findings.py"
_POLISH_FINDINGS_PROJECTION_PRIOR_SHA = "sha256:f60d755cd99dd853aaf5dfe7d51698c116c274aa0b74866e4e2e214f5077e5ab"
_POLISH_FINDINGS_PROJECTION_SHA = "sha256:c5a4646d65ca5398de8f83db3ac3deab5089aaf2d73d608a1dbb49a2c487345b"


def _readopt_polish_findings_projection(root, previous, rows, files, gaps, reviewed):
    """Restore polish-findings roles and pure-Python closure denials across the updated source."""
    owner = "vstd-polish-findings-projection"
    path = _POLISH_FINDINGS_PROJECTION_PATH
    prior, row = previous.get(owner), rows.get(owner)
    if prior is None or row is None:
        return
    if (value_digest(prior["classification"].get("VERIFIER"))
            != "sha256:932a17f0f22e947c092908e9b1576b9a5065ba8dd5cc7f7382f8a0fce6ab1cb4"):
        return
    if (files.get(path) != _POLISH_FINDINGS_PROJECTION_SHA
            or bytes_digest((root / path).read_bytes()) != _POLISH_FINDINGS_PROJECTION_SHA):
        return
    if (prior.get("object_id") != owner or row.get("object_id") != owner
            or prior.get("kind") != "VERIFIER" or row.get("kind") != "VERIFIER"
            or {s[5:] for s in prior["surfaces"] if s.startswith("file:")} != {path}
            or {s[5:] for s in row["surfaces"] if s.startswith("file:")} != {path}
            or any("file:" + path in other["surfaces"] for oid, other in rows.items() if oid != owner)):
        raise ValueError("PACKAGE_POLISH_FINDINGS_OWNER_DIFFERS")
    selected = [gap for gap in gaps if gap["object_id"] == owner and gap["path"] == path
                and (gap["stage"], gap["gap"]) == ("source_semantics", "SOURCE_SEMANTICS_CHANGED")]
    if len(selected) != 1:
        return
    gap = selected[0]
    reopened = {"status": "UNRESOLVED", "evidence": [], "reason":
        f"Reopened: the semantics of {path} changed after this answer was reviewed, "
        "so it is not inherited and must be reviewed again."}
    # 1. Restore MEASUREMENT and POLICY classifications and obligations from semantic review.
    family = package_semantic_review_polish
    suffix = _PACKAGE_REVIEW_OBLIGATION_SUFFIXES[family]
    applies_plans = []
    for kind in ("MEASUREMENT", "POLICY"):
        if kind not in gap["classifications"] or row["classification"].get(kind) != reopened:
            return
        proof = _canonical_review_selection(
            root, {**row, "classification": {}, "obligations": {}},
            files, family, kind, "PACKAGE_POLISH_FINDINGS", refresh_reviewed=True,
        )
        decision = proof["decision"]
        compiled = {**decision, "reason": _compiled_classification_reason(decision["status"], decision["reason"])}
        old = prior["classification"][kind]
        if (compiled["status"] != "APPLIES"
                or compiled["evidence"] != [{"path": path, "sha256": _POLISH_FINDINGS_PROJECTION_SHA}]
                or old != {**compiled, "evidence": [{"path": path, "sha256": _POLISH_FINDINGS_PROJECTION_PRIOR_SHA}]}):
            return
        bindings = {}
        for name, answer in proof["bindings"].items():
            expected_binding = {**answer, "reason": decision["reason"] + suffix}
            prior_binding = {**expected_binding, "evidence": old["evidence"]}
            blank = {"reason": "", "evidence": [], "declaration": dict.fromkeys(answer["declaration"], "")}
            if (prior["obligations"].get(name) != prior_binding or row["obligations"].get(name) != blank
                    or name not in gap["obligations"]):
                return
            bindings[name] = expected_binding
        applies_plans.append((kind, compiled, bindings))
    # 2. Verify live closed pure-Python symbol closure and restore 24 DOES_NOT_APPLY kinds.
    denial_kinds = tuple(
        kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
        if kind not in ("MEASUREMENT", "POLICY", "VERIFIER")
    )
    if len(denial_kinds) != 24 or not set(denial_kinds) <= set(gap["classifications"]):
        return
    from verifier.runtime import package_kind_requirements as kinds_req
    package_dirs: set[str] = set()
    for rel in files:
        for prefix, _top_pkg in kinds_req._SYMBOL_CLOSURE_PKG_ROOTS:
            if rel.startswith(prefix):
                base_depth = len(prefix.rstrip("/").split("/")) + 1
                parts = rel.split("/")[:-1]
                for idx in range(base_depth, len(parts) + 1):
                    package_dirs.add("/".join(parts[:idx]))
                break
    closure = kinds_req._sc_build_symbol_closure(
        root, (path,), files, frozenset(package_dirs), package_semantic_review_records, fail_fast=True,
    )
    if closure.get("status") != "CLOSED" or closure.get("write_sites") or closure.get("vocab"):
        return
    denial_plans = []
    prior_ev = [{"path": path, "sha256": _POLISH_FINDINGS_PROJECTION_PRIOR_SHA}]
    current_ev = [{"path": path, "sha256": _POLISH_FINDINGS_PROJECTION_SHA}]
    for kind in denial_kinds:
        if row["classification"].get(kind) != reopened:
            return
        old = prior["classification"].get(kind)
        if not isinstance(old, dict) or old.get("status") != "DOES_NOT_APPLY" or old.get("evidence") != prior_ev:
            return
        denial_plans.append((kind, {**old, "evidence": current_ev}))
    for kind, compiled, bindings in applies_plans:
        row["classification"][kind] = compiled
        row["obligations"].update(deepcopy(bindings))
        _remember_reviewed_classification(reviewed, owner, kind, compiled, "polish findings source review")
        gap["classifications"] = [k for k in gap["classifications"] if k != kind]
        gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})
        renewed = set(gap["obligations"]).intersection(bindings)
        gap["obligations"] = sorted(set(gap["obligations"]) - renewed)
        gap["readopted_obligations"] = sorted(set(gap.get("readopted_obligations", ())) | renewed)
    for kind, decision in denial_plans:
        row["classification"][kind] = decision
        _remember_reviewed_classification(reviewed, owner, kind, decision, "polish findings symbol-closure review")
        gap["classifications"] = [k for k in gap["classifications"] if k != kind]
        gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})



# Answers reopened only by the reviewed Tier 4 (CLOSURE) admission, coarse machine-
# environment and pin edits.  Each owner names the exact paths whose change may reopen
# it and the kinds its installed semantic-review family still produces.  An answer is
# readopted only when that family, replayed on the current bytes, yields the prior
# answer's exact status, reason and evidence path set.  Reviewed deltas:
# - fixture_recovery_inputs.py recognizes the Polish 1 and Tier 4 reasons-ledger epochs
#   while normalizing the fixture ledger; it adds no participant, money, market or
#   physical path.
# - package_contract_coverage.py and package_contract_profiles.py admit tier 4, bound
#   its required coordinates to tiers 1-3, read the coarse machine environment and add
#   current source pins.
# - package_kind_requirements.py keeps Tier 4 coordinates out of the citation BENCH
#   seal and updates source pins.
# - the original-kind catalogs enroll the Tier 4 reasons-ledger successor, the two
#   schema revisions and the refreshed source pins.
# - package_polish.py admits requested tier 4 (CLOSURE), records the coarse machine
#   environment and adds a compact report fallback.
# - self_polish_tiers.py adds the tier 4 CLOSURE branch, gated on a fresh tier 3 PASS.
# - self_polish_estate.py raises the per-file byte cap from 32 MiB to 64 MiB.
# - package_source_contracts.py adds the Tier 4 source-representation closure route
#   (a static, parse-only import closure over the reviewed owned source) and
#   package_polish_schema_validation.py admits its tier-4 slug for conditional
#   source bindings; the polish controller's reviewed roles are unchanged.
_SOURCE_SUCCESSOR_FAMILY_REVIEWS = {
    "vstd-package-worker-exchange": (
        package_semantic_review_operations, ("FINBOT", "MARKET", "PROTOCOL", "ROBOT"),
        ("src/verifier/runtime/fixture_recovery_inputs.py",),
    ),
    "vstd-package-graph-contract": (
        package_semantic_review_admission, ("POLICY",),
        ("src/verifier/runtime/package_contract_coverage.py",
         "src/verifier/runtime/package_contract_profiles.py"),
    ),
    "vstd-package-kind-requirements": (
        package_semantic_review_admission, ("POLICY",),
        ("src/verifier/runtime/package_kind_requirements.py",),
    ),
    "vstd-package-semantic-review-policy": (
        package_semantic_review_admission, ("POLICY",),
        ("src/verifier/runtime/package_original_kind_catalog.py",
         "src/verifier/runtime/package_original_kind_catalog_experiments_hardware.py",
         "src/verifier/runtime/package_original_kind_catalog_python_apps_public_cli.py",
         "src/verifier/runtime/package_original_kind_catalog_repository_assets.py",
         "src/verifier/runtime/package_original_kind_catalog_retained.py",
         "src/verifier/runtime/package_original_kind_catalog_runtime.py",
         "src/verifier/runtime/package_original_kind_catalog_scripts_examples.py",
         # The MODEL-3.2 backend rewords the computation review's MODEL declarations
         # and re-pins the retained profile's sources; the policy role is unchanged.
         "src/verifier/runtime/package_original_review_computation.py"),
    ),
    "vstd-package-polish-controller": (
        package_semantic_review_polish,
        ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
        ("src/verifier/runtime/package_polish.py",
         "src/verifier/runtime/package_polish_schema_validation.py",
         "src/verifier/runtime/package_source_contracts.py"),
    ),
    "vstd-self-polish-tier-controller": (
        package_semantic_review_self_polish,
        ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR"),
        ("src/verifier/runtime/self_polish_tiers.py",),
    ),
    "vstd-source-provenance-observer": (
        package_semantic_review_verifier, ("MEASUREMENT", "PROTOCOL", "SENSOR"),
        ("src/verifier/runtime/self_polish_estate.py",),
    ),
    # The manifest binds the source content it describes, not the commit: the manifest
    # coordinate is computed by tier_zero_manifest.source_content_coordinate and these four
    # sources read it where they read the commit coordinate.  Each reviewed answer is
    # replayed on the current bytes and must keep its exact prior meaning.
    # Agent update (Claude, 2026-12-25), not yet read by Tyler: namespace_manifest.py
    # gains a run-scoped normalization memo (same validated result, a fresh copy per
    # caller, nothing kept outside the scope), so its POLICY answer is replayed on the
    # new bytes the same way and must keep its exact prior meaning.  Its VERIFIER
    # primary is replayed by the audited runtime profile (_WINDOWS_REVIEWED_RUNTIME_PRIMARIES).
    "vstd-manifest-admission": (
        package_semantic_review_admission, ("POLICY",),
        ("src/verifier/runtime/tier_zero_manifest.py",
         "src/verifier/runtime/namespace_manifest.py"),
    ),
    "vstd-native-gate-suite": (
        package_semantic_review_verifier, ("MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION"),
        ("src/verifier/runtime/manifest_gate.py",),
    ),
    "vstd-repository-admission-reconciler": (
        package_semantic_review_verifier, ("MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR"),
        ("src/verifier/runtime/package_admission.py",
         # The Tier 4 import-closure reasons epoch is accepted by namespace admission.
         "src/verifier/runtime/namespace_admission.py",
         # The MODEL-3.2 Linux backend moves the reconciler's denominator copy.
         "src/verifier/runtime/tier_zero_reconcile.mjs"),
    ),
    "vstd-tier-zero-orchestrator": (
        package_semantic_review_self_polish, ("ACTUATOR", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR"),
        ("src/verifier/runtime/tier_zero.py",),
    ),
    # The native specimen images were rebuilt on the declared reference runtime
    # (standalone CPython 3.12.10).  Only payload literals moved; each reviewed
    # registry answer is replayed on the new bytes and must keep its meaning.
    "vstd-self-polish-native-case-registry": (
        package_semantic_review_self_polish, ("POLICY",),
        ("src/verifier/runtime/self_polish_native_cases.py",
         "src/verifier/runtime/self_polish_native_sim_case_patch.py",
         "src/verifier/runtime/self_polish_native_tier3_cases.py",
         # The TRAIN-4.1 Tier 4 specimen was rebuilt on the same reference
         # runtime; the registry answers must again keep their meaning.
         "src/verifier/runtime/self_polish_native_tier4_cases.py"),
    ),
    # The extension replay gains the installed Tier 4 CLOSURE replay beside the
    # prepared Tier 5-9 replay: the same replay, execution and recheck roles,
    # appended after the reviewed anchors.  Each answer must keep its meaning.
    "vstd-self-polish-native-replay-controller": (
        package_semantic_review_self_polish,
        ("TRANSACTION", "MEASUREMENT", "SENSOR", "ACTUATOR", "PROTOCOL", "POLICY"),
        ("src/verifier/runtime/self_polish_native_extension_replay.py",),
    ),
    # The consequence graph is fail-closed again: a structurally financial
    # endpoint leaves the typed REAL_FINANCIAL set only on an explicit
    # DOES_NOT_APPLY FINBOT answer, not on an unresolved or missing one, in the
    # Python graph and its Node mirror.  The cited line ranges are unchanged;
    # each answer must keep its meaning.
    "vstd-namespace-rule-engine": (
        package_semantic_review_admission, ("POLICY",),
        ("src/verifier/runtime/namespace_consequences.py",
         "src/verifier/runtime/namespace_consequences.mjs"),
    ),
    # The Tier 1 ledger builder's expected installed route inventory digest moves to
    # the inventory after the MODEL-3.2 Linux backend renamed one route's scope; every
    # count and every other row is unchanged.  Each answer must keep its meaning.
    "vstd-tier1-evidence-ledger": (
        package_semantic_review_scripts,
        ("LEDGER", "ACTUATOR", "CONTROLLER", "MEASUREMENT", "SENSOR", "PROTOCOL",
         "POLICY", "TRANSACTION"),
        ("scripts/build_self_polish_tier1_ledger.py",),
    ),
}
_SOURCE_SUCCESSOR_FAMILY_PRODUCER = "source successor family review"


def _source_successor_family_answers(root, previous, rows, files, owner, reopened_kinds):
    """Replay one enrolled family; return only answers identical to the prior meaning."""
    family, kinds, _ = _SOURCE_SUCCESSOR_FAMILY_REVIEWS[owner]
    prior, row = previous.get(owner), rows.get(owner)
    if prior is None or row is None or prior.get("kind") != row.get("kind"):
        return {}, {}
    paths = {surface[5:] for surface in row["surfaces"] if surface.startswith("file:")}
    if (paths != {surface[5:] for surface in prior["surfaces"] if surface.startswith("file:")}
            or any("file:" + path in other["surfaces"] for namespace in (previous, rows)
                   for identifier, other in namespace.items() if identifier != owner for path in paths)):
        return {}, {}
    suffix = _PACKAGE_REVIEW_OBLIGATION_SUFFIXES[family]
    decisions, bindings = {}, {}
    for kind in kinds:
        old = prior["classification"].get(kind)
        if kind not in reopened_kinds or type(old) is not dict:
            continue
        proof = _canonical_review_selection(
            root, {**row, "classification": {}, "obligations": {}},
            files, family, kind, "PACKAGE_SOURCE_SUCCESSOR", refresh_reviewed=True,
        )
        decision = proof["decision"]
        meaning = {**old, "evidence": [ref["path"] for ref in old["evidence"]]}
        selected = None
        for cell in (decision, {**decision, "reason": _compiled_classification_reason(
                decision["status"], decision["reason"])}):
            if {**cell, "evidence": [ref["path"] for ref in cell["evidence"]]} == meaning:
                selected = cell
        if (selected is None or not selected["evidence"]
                or any(files.get(ref["path"]) != ref["sha256"] for ref in selected["evidence"])):
            continue
        decisions[kind] = deepcopy(selected)
        for name, answer in proof["bindings"].items():
            expected = {**answer, "reason": decision["reason"] + suffix}
            previous_binding = prior["obligations"].get(name)
            if (type(previous_binding) is dict
                    and {**previous_binding, "evidence": [ref["path"] for ref in previous_binding.get("evidence", ())]}
                    == {**expected, "evidence": [ref["path"] for ref in expected["evidence"]]}):
                bindings[name] = deepcopy(expected)
    return decisions, bindings


def _readopt_source_successor_family_reviews(root, previous, rows, files, gaps, reviewed):
    """Readopt enrolled family answers reopened only by their enrolled source paths."""
    for owner, (_, kinds, enrolled_paths) in _SOURCE_SUCCESSOR_FAMILY_REVIEWS.items():
        selected = [gap for gap in gaps if gap["object_id"] == owner]
        if (not selected or any(gap["path"] not in enrolled_paths
                                or (gap.get("stage"), gap.get("gap")) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
                                for gap in selected)):
            continue
        reopened_kinds = set().union(*(gap["classifications"] for gap in selected)) & set(kinds)
        if not reopened_kinds:
            continue
        markers = [{"status": "UNRESOLVED", "evidence": [],
                    "reason": f"Reopened: the semantics of {gap['path']} changed after this answer was reviewed, "
                              "so it is not inherited and must be reviewed again."} for gap in selected]
        row = rows[owner]
        if any(row["classification"].get(kind) not in markers for kind in reopened_kinds):
            continue
        decisions, bindings = _source_successor_family_answers(root, previous, rows, files, owner, reopened_kinds)
        reopened_names = set().union(*(gap["obligations"] for gap in selected))
        for kind, decision in decisions.items():
            row["classification"][kind] = decision
            _remember_reviewed_classification(reviewed, owner, kind, decision, _SOURCE_SUCCESSOR_FAMILY_PRODUCER)
        renewed = set()
        for name, binding in bindings.items():
            current = row["obligations"].get(name)
            if (name in reopened_names and name.split("-", 1)[0] in decisions and type(current) is dict
                    and current == {"reason": "", "evidence": [],
                                    "declaration": dict.fromkeys(binding["declaration"], "")}):
                row["obligations"][name] = binding
                renewed.add(name)
        for gap in selected:
            restored = set(gap["classifications"]) & set(decisions)
            gap["classifications"] = [kind for kind in gap["classifications"] if kind not in restored]
            gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), *restored})
            gap["obligations"] = [name for name in gap["obligations"] if name not in renewed]
            if renewed:
                gap["readopted_obligations"] = sorted({*gap.get("readopted_obligations", ()), *renewed})


# MODEL-3.2 gained a Linux address-space backend beside the Windows Job Object.
# The exact-source computation review was re-read for the new contract bytes:
# MEASUREMENT, SENSOR and ACTUATOR now name the declared backend, the TRANSACTION,
# POLICY and PROTOCOL declarations name both backends, and every status and
# evidence denominator is unchanged.  Only answers reopened solely by this one
# reviewed source transition are re-derived from the installed review.
_MODEL_HARDWARE_BACKEND_OWNER = "vstd-model"
_MODEL_HARDWARE_BACKEND_PATH = "src/verifier/domains/contracts/model_hardware_observation.py"
_MODEL_HARDWARE_BACKEND_TRANSITION = (
    "sha256:10b569f2098caf2d89abe2b882b6243275b89ec587630f2f73e583e293e0f97b",  # predecessor pin
    "sha256:d31ba36bf877020af2fe7613071ba87d15f50dbd8958327bd6d8a47d0800eb6a",
)
_MODEL_HARDWARE_BACKEND_REVIEW_KINDS = frozenset({
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION",
})
_MODEL_HARDWARE_BACKEND_PRODUCER = "model hardware backend source review"


def _readopt_model_hardware_backend_review(root, previous, rows, files, gaps, reviewed):
    """Re-derive computation-review answers reopened only by the backend transition."""
    owner, path = _MODEL_HARDWARE_BACKEND_OWNER, _MODEL_HARDWARE_BACKEND_PATH
    old_sha, new_sha = _MODEL_HARDWARE_BACKEND_TRANSITION
    row, prior = rows.get(owner), previous.get(owner)
    if row is None or prior is None or row.get("kind") != prior.get("kind"):
        return
    selected = [gap for gap in gaps if gap["object_id"] == owner]
    if (not selected
            or any(gap["path"] != path
                   or (gap.get("stage"), gap.get("gap")) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
                   for gap in selected)
            or files.get(path) != new_sha or bytes_digest((root / path).read_bytes()) != new_sha
            or not any(ref["path"] == path and ref["sha256"] == old_sha
                       for cell in prior["classification"].values() for ref in cell.get("evidence", ()))):
        return
    paths = {surface[5:] for surface in row["surfaces"] if surface.startswith("file:")}
    if (paths != {surface[5:] for surface in prior["surfaces"] if surface.startswith("file:")}
            or any("file:" + owned in other["surfaces"] for identifier, other in rows.items()
                   if identifier != owner for owned in paths)):
        return
    marker = {"status": "UNRESOLVED", "evidence": [],
              "reason": f"Reopened: the semantics of {path} changed after this answer was reviewed, "
                        "so it is not inherited and must be reviewed again."}
    reopened_kinds = set().union(*(gap["classifications"] for gap in selected)) & _MODEL_HARDWARE_BACKEND_REVIEW_KINDS
    reopened_names = set().union(*(gap["obligations"] for gap in selected))
    # An earlier carry-over may already have restored a reopened role with its
    # prior wording.  Those cells are re-derived too, because the prior wording
    # named only the Windows backend; only an exact prior-meaning cell qualifies.
    carried = set().union(*(gap.get("readopted_classifications", ()) for gap in selected)) & _MODEL_HARDWARE_BACKEND_REVIEW_KINDS
    carried_names = set().union(*(gap.get("readopted_obligations", ()) for gap in selected))

    def _meaning(cell):
        return {**cell, "evidence": [ref["path"] for ref in cell.get("evidence", ())]}
    family = package_original_review_computation
    suffix = _PACKAGE_REVIEW_OBLIGATION_SUFFIXES[family]
    seed = {**row, "classification": {}, "obligations": {}}
    restored, renewed = set(), set()
    for kind in sorted(reopened_kinds | carried):
        old = prior["classification"].get(kind)
        if type(old) is not dict:
            continue
        current_cell = row["classification"].get(kind)
        proof = _canonical_review_selection(root, seed, files, family, kind,
                                            "PACKAGE_MODEL_HARDWARE_BACKEND", refresh_reviewed=True)
        decision = proof["decision"]
        # A carried cell qualifies only with its exact prior meaning, or as the
        # exact re-derived answer an earlier source review already installed.
        if current_cell != marker and not (kind in carried and type(current_cell) is dict
                                           and (_meaning(current_cell) == _meaning(old)
                                                or current_cell == decision)):
            continue
        if (decision["status"] != old.get("status")
                or [ref["path"] for ref in decision["evidence"]] != [ref["path"] for ref in old.get("evidence", ())]
                or any(files.get(ref["path"]) != ref["sha256"] for ref in decision["evidence"])):
            continue
        row["classification"][kind] = deepcopy(decision)
        _remember_reviewed_classification(reviewed, owner, kind, decision, _MODEL_HARDWARE_BACKEND_PRODUCER)
        restored.add(kind)
        for name, answer in proof["bindings"].items():
            current = row["obligations"].get(name)
            earlier = prior["obligations"].get(name)
            blank = {"reason": "", "evidence": [], "declaration": dict.fromkeys(answer["declaration"], "")}
            renewed_binding = {**answer, "reason": decision["reason"] + suffix}
            if (name in carried_names and current == renewed_binding):
                renewed.add(name)
                continue
            if ((name in reopened_names and type(current) is dict and current == blank)
                    or (name in carried_names and type(current) is dict and type(earlier) is dict
                        and _meaning(current) == _meaning(earlier))):
                row["obligations"][name] = {**deepcopy(answer), "reason": decision["reason"] + suffix}
                renewed.add(name)
    for gap in selected:
        back = set(gap["classifications"]) & restored
        gap["classifications"] = [kind for kind in gap["classifications"] if kind not in back]
        if back:
            gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), *back})
        gap["obligations"] = [name for name in gap["obligations"] if name not in renewed]
        if renewed:
            gap["readopted_obligations"] = sorted({*gap.get("readopted_obligations", ()), *renewed})


# The generic accelerator sensor's hand-reviewed answers cite its three owned adapters.
# base.py gained only coarse_machine_environment() and vendor_conditionality_for_object(),
# which read PATH for vendor tools (shutil.which) and return a bounded descriptor; they
# open no file, start no process, write nothing and add no new role vocabulary.  The
# answers are readopted only while the owned closure still verifies exactly that.
_ACCELERATOR_SENSOR_OWNER = "vstd-generic-accelerator-evidence-sensor"
_ACCELERATOR_SENSOR_BASE = "src/verifier/hardware/adapters/base.py"
_ACCELERATOR_SENSOR_BASE_TRANSITION = (
    "sha256:75d5c45e782fb5a58bb2d1c77c1a552b05baedc048f5903f2a714b231509d2c9",
    "sha256:47582378e558220436eaf616c78518ded3bc3d052d6f202fccccee4113a83728",
)
_ACCELERATOR_SENSOR_CLOSURE_VOCABULARY = frozenset({"ASSET", "SENSOR"})
_ACCELERATOR_SENSOR_PRODUCER = "accelerator sensor symbol-closure review"


def _accelerator_sensor_successor_answers(root, previous, rows, files, reopened_kinds):
    owner, base = _ACCELERATOR_SENSOR_OWNER, _ACCELERATOR_SENSOR_BASE
    old_sha, new_sha = _ACCELERATOR_SENSOR_BASE_TRANSITION
    prior, row = previous.get(owner), rows.get(owner)
    if prior is None or row is None or prior.get("kind") != row.get("kind"):
        return {}
    paths = tuple(sorted(surface[5:] for surface in row["surfaces"] if surface.startswith("file:")))
    if (base not in paths or files.get(base) != new_sha
            or bytes_digest((root / base).read_bytes()) != new_sha
            or set(paths) != {surface[5:] for surface in prior["surfaces"] if surface.startswith("file:")}
            or any("file:" + path in other["surfaces"] for namespace in (previous, rows)
                   for identifier, other in namespace.items() if identifier != owner for path in paths)):
        return {}
    from verifier.runtime import package_kind_requirements as kinds_req
    package_dirs: set[str] = set()
    for rel in files:
        for prefix, _top_pkg in kinds_req._SYMBOL_CLOSURE_PKG_ROOTS:
            if rel.startswith(prefix):
                base_depth = len(prefix.rstrip("/").split("/")) + 1
                parts = rel.split("/")[:-1]
                for idx in range(base_depth, len(parts) + 1):
                    package_dirs.add("/".join(parts[:idx]))
                break
    closure = kinds_req._sc_build_symbol_closure(
        root, paths, files, frozenset(package_dirs), package_semantic_review_records, fail_fast=True,
    )
    if (closure.get("status") != "CLOSED" or closure.get("write_sites")
            or set(closure.get("vocab") or ()) != _ACCELERATOR_SENSOR_CLOSURE_VOCABULARY):
        return {}
    prior_evidence = [{"path": path, "sha256": old_sha if path == base else files[path]} for path in paths]
    current_evidence = [{"path": path, "sha256": files[path]} for path in paths]
    answers = {}
    for kind in reopened_kinds:
        old = prior["classification"].get(kind)
        if (type(old) is dict and old.get("status") in ("APPLIES", "DOES_NOT_APPLY")
                and sorted(old.get("evidence", ()), key=lambda ref: ref["path"]) == prior_evidence):
            answers[kind] = {**deepcopy(old), "evidence": deepcopy(current_evidence)}
    return answers


def _readopt_accelerator_sensor_successor(root, previous, rows, files, gaps, reviewed):
    owner = _ACCELERATOR_SENSOR_OWNER
    selected = [gap for gap in gaps if gap["object_id"] == owner]
    if (len(selected) != 1 or selected[0]["path"] != _ACCELERATOR_SENSOR_BASE
            or (selected[0].get("stage"), selected[0].get("gap")) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")):
        return
    gap, row = selected[0], rows[owner]
    marker = {"status": "UNRESOLVED", "evidence": [],
              "reason": f"Reopened: the semantics of {_ACCELERATOR_SENSOR_BASE} changed after this answer was "
                        "reviewed, so it is not inherited and must be reviewed again."}
    reopened_kinds = [kind for kind in gap["classifications"] if row["classification"].get(kind) == marker]
    answers = _accelerator_sensor_successor_answers(root, previous, rows, files, reopened_kinds)
    for kind, answer in answers.items():
        row["classification"][kind] = answer
        _remember_reviewed_classification(reviewed, owner, kind, answer, _ACCELERATOR_SENSOR_PRODUCER)
    gap["classifications"] = [kind for kind in gap["classifications"] if kind not in answers]
    gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), *answers})



# The MODEL-3.2 Linux backend re-pins or rewords these owned sources.  Each
# owner's answers are readopted unchanged by their own reviewed routes; its
# authored Tier-0 declarations are carried only while the role answer keeps
# its prior meaning, the prior binding is that authored declaration, and every
# moved evidence path is exactly one of the reviewed transitions below.
_MODEL_HARDWARE_LINUX_DECLARATION_CARRIES = {
    "vstd-test-current-object-regressions": {
        "tests/test_current_model_hardware_observation.py": (
            "sha256:e14ec89d7d138acb135ae4dd4b620f6bdce9c4c0a7a9beb95fb360dfed1ae1de",  # predecessor pin
            "sha256:b2636e41fe0ea18620ac1688f4667d019426cbc34b439f8bb9a9262d4bf516e9",
        ),
    },
    "vstd-test-namespace-admission-regressions": {
        "tests/test_package_harness_applicability.py": (
            "sha256:9e0c96394c423947f40526a7366d6a7f5b58868efdb0734b1716198079aa9870",  # predecessor pin
            "sha256:a4b68dc9970790745c313632d49a9f863a9f7056ca821520c5410133a2929d9a",
        ),
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:24e70fcbb0c6e6c839e47ed012b7e64e2eb86c675df70bba00658a582e0df020",  # predecessor pin
            "sha256:1293f06fa128d1b338c3e4543e3d5cc8cdeae846fbf6169d95cb40ae7e278c26",  # predecessor pin
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:37149e0f152238ab1041cf0978b8e9a08a80c50c577b44ae786fda325f41c740",  # predecessor pin
            "sha256:f4d74caf6ebc1ce2834bc9f923b80f86208ec775a6fb617e37e140450b932cdf",  # predecessor pin
        ),
    },
    "vstd-test-polish-regressions": {
        "tests/test_self_polish_native_tier3_cases.py": (
            "sha256:4090b7124104cacea68c2f365d92c6c1aea4b6960c38f46a4ecdf5b096eaae08",  # predecessor pin
            "sha256:977047781cbd97ae834c514e67d8ded614ba73970f86de513f25c209a82bc4a8",
        ),
    },
    "vstd-self-polish-native-case-corpus": {
        "scripts/build_self_polish_native_tier3_cases.py": (
            "sha256:c002ce6348571c57d998ea24d2ab5f2998a12000a198d57c5b8be036f93d43e6",  # predecessor pin
            "sha256:0cd35f10e3ace177cb4ce6b3285cd9b52eaa520ad1442f853816d6cd1c743a3e",
        ),
    },
    "vstd-package-self-polish-assets": {
        "src/verifier/standard/SELF_POLISH_STATICS.md": (
            "sha256:a30c93fc4900a977fa84a6864eaa8b797857192ee8398384de0e8b29baf748da",  # predecessor pin
            "sha256:45f2dadad1966d48213322ef785aa1b03d18f398decad7a7096157c65951a1f5",
        ),
    },
    "vstd-current-model-policy-assets": {
        "src/verifier/standard/CURRENT_MODEL_HARDWARE_OBSERVATION.md": (
            "sha256:c1d42f4befb405a26a33a6fc7548a92157f1a74eb401b9084ebb15563be2d4ef",  # predecessor pin
            "sha256:80f8bfacbd227b371bfa8d96777d33867daa826538c1a94191bb88eb3f425cfd",
        ),
    },
    "vstd-package-semantic-ownership-policy": {
        "src/verifier/runtime/package_semantic_ownership.py": (
            "sha256:78696bc29285fd18b0bcbd4fe469b588110f82769e1c702d4049dc3e1ad3a3fc",  # predecessor pin
            "sha256:c851a04af5b94e42f935d80f7de6c54074b32f25698be4540fca4891c806e95f",
        ),
        "src/verifier/runtime/package_semantic_ownership_domains_sim_model.py": (
            "sha256:1d5febbc92fc250eca351e4fd3d74d2c12c8dc419a05d4d4e6708121f8941779",  # predecessor pin
            "sha256:c8a64fefdc7eef6ed4099beaf26a5a9849aeb3f4078f72d05a770363341e3f47",
        ),
    },
}
# Proven absence counts re-pins these owned tests; their authored declarations
# are carried by the same rules.
_PROVEN_ABSENCE_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_package_contract_coverage.py": (
            "sha256:31fad274dd8222809502ca1d2f9a27ce491d3e9fc0faadde85eb57f7c74c4ef8",  # predecessor pin
            "sha256:3664d63c6c4e839fb42fce2b1175f6694e525e888f05f12b206f7109154a51ef",
        ),
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:1293f06fa128d1b338c3e4543e3d5cc8cdeae846fbf6169d95cb40ae7e278c26",  # predecessor pin
            "sha256:c27db98a7471abcfedfd50f65b2b0188adc5ce2e5e474ffa6e376001273b677c",  # predecessor pin
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:f4d74caf6ebc1ce2834bc9f923b80f86208ec775a6fb617e37e140450b932cdf",  # predecessor pin
            "sha256:6d146c89a6fbfb15cb9b204ad551787f4a754d98695bb41325817d654fccff63",  # predecessor pin
        ),
    },
}
# The Tier 4 CLOSURE replay re-pins the same two census tests and adds one
# cumulative polish-prefix case; their authored declarations are carried by the same rules.
_TIER4_CLOSURE_REPLAY_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:c27db98a7471abcfedfd50f65b2b0188adc5ce2e5e474ffa6e376001273b677c",  # predecessor pin
            "sha256:cbbbbdcd61986cd63c3df5fc891f6d48cce6bba9c3c619e9c6611718d6a4a949",  # predecessor pin
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:6d146c89a6fbfb15cb9b204ad551787f4a754d98695bb41325817d654fccff63",  # predecessor pin
            "sha256:212c6a7381eb9b406f6d7c4834dd7fd5242414607d5ad0d50ae76bd607010fd4",  # predecessor pin
        ),
    },
    "vstd-test-polish-regressions": {
        "tests/test_package_polish_cumulative_graph.py": (
            "sha256:fa7b88f2c1a7b0c71a51bafd6da3eb7c5284f22f4f23069a67a0cf6a4d5aea34",  # predecessor pin
            "sha256:c64a7b74e1378f269dee59418a65081e45ef127c726ab1e0a2630e012a8b6d1c",  # predecessor pin
        ),
    },
}
# Exact-input polish reuse re-pins the same two census tests and adds three
# reuse cases to the cumulative polish-prefix test.
_POLISH_REUSE_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:cbbbbdcd61986cd63c3df5fc891f6d48cce6bba9c3c619e9c6611718d6a4a949",  # predecessor pin
            "sha256:1742fce348bab7f75cf0f21fd58ce12bf0743d0f59a6fbe42ad8206992b913a2",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:212c6a7381eb9b406f6d7c4834dd7fd5242414607d5ad0d50ae76bd607010fd4",  # predecessor pin
            "sha256:695560aeeb7491f48b76b65fb43e8c3a7b2cdd36a509972f430c5b49c1242def",
        ),
    },
    "vstd-test-polish-regressions": {
        "tests/test_package_polish_cumulative_graph.py": (
            "sha256:c64a7b74e1378f269dee59418a65081e45ef127c726ab1e0a2630e012a8b6d1c",  # predecessor pin
            "sha256:590910868cadc279dd39febc186e6aeca68713611b9246d9f8dfc53f674a6879",
        ),
    },
}
# Scoped polish runs re-pin the two census tests, add two cases to the
# cumulative polish-prefix test and move the Tier 1 ledger test's expected
# inventory digest.
_SCOPED_POLISH_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:1742fce348bab7f75cf0f21fd58ce12bf0743d0f59a6fbe42ad8206992b913a2",  # predecessor pin
            "sha256:b2798a091a7004f66a26e0c2033a291b49ba1b4260ed0bf4bd6ba2c9105c24f0",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:695560aeeb7491f48b76b65fb43e8c3a7b2cdd36a509972f430c5b49c1242def",  # predecessor pin
            "sha256:fb5a7bb22162468dcca81325fbd7e00d72b69660cfb77cdd7a263d4bd4599943",
        ),
    },
    "vstd-test-polish-regressions": {
        "tests/test_build_self_polish_tier1_ledger.py": (
            "sha256:bf9afd821dc3f2e8155ad8f3813af43ac0d7c93569ab9502c538d63627e6482a",  # predecessor pin
            "sha256:38b180db2a51b64d23fafd5b86ec734f76d712614d65cd560279377006f6be1a",
        ),
        "tests/test_package_polish_cumulative_graph.py": (
            "sha256:590910868cadc279dd39febc186e6aeca68713611b9246d9f8dfc53f674a6879",  # predecessor pin
            "sha256:5ecef426610defc66bdc1662234aa0a0439e984c75fc6ec3998b1dc590fe4636",
        ),
    },
}
# The per-census import-closure memo re-pins the two census tests and adds one
# case to the cumulative polish-prefix test.
_CLOSURE_MEMO_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:b2798a091a7004f66a26e0c2033a291b49ba1b4260ed0bf4bd6ba2c9105c24f0",  # predecessor pin
            "sha256:fed696d8e8523c5159023f874799dd3945eacf0887659492add5c51e68969a6a",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:fb5a7bb22162468dcca81325fbd7e00d72b69660cfb77cdd7a263d4bd4599943",  # predecessor pin
            "sha256:103121a7156ef17c575e0eddd9c76ad83427dc208e460795031f9551a9cce144",
        ),
    },
    "vstd-test-polish-regressions": {
        "tests/test_package_polish_cumulative_graph.py": (
            "sha256:5ecef426610defc66bdc1662234aa0a0439e984c75fc6ec3998b1dc590fe4636",  # predecessor pin
            "sha256:aace6dc986f61a7aaa6b221f7d54510e1f3f9cfa90ddce62e1e15c870c9b3fb5",
        ),
    },
}
# The Tier 4 count corrections change three admission tests and re-pin the two
# census tests.
_TIER4_COUNT_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_manifest_gate.py": (
            "sha256:44dacd1b8b00e9afdc8d24506169a2dff9f0a09a03ee89fedfd271cde289eb67",  # predecessor pin
            "sha256:c531f9f1a390975e075fd7ff58add58c360c1fcc7524e8855470ea231f23c3e1",
        ),
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:fed696d8e8523c5159023f874799dd3945eacf0887659492add5c51e68969a6a",  # predecessor pin
            "sha256:644ced826c6d55e8398cddb5a3065500ffba88172ea1441d13cbb22465922324",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:103121a7156ef17c575e0eddd9c76ad83427dc208e460795031f9551a9cce144",  # predecessor pin
            "sha256:ba4fc5ae101e6bbd56e98c7999c1633448a8b3d74dbc519e0ae6c6a30e084e0c",
        ),
        "tests/test_package_semantic_review_scripts.py": (
            "sha256:1d9f14015110f7ff19496e018da54fec81b71f0ef810d1f2a90362d6927a83f3",  # predecessor pin
            "sha256:cb44fd376b50006b23ff46a9a0375ed7adbdc597cc4ea1296d17658d0f731897",
        ),
        "tests/test_package_source_contracts.py": (
            "sha256:12654a8a8f43eb79e71020d6668cf02bd5fd579fb9ed7721c9b18f254e0b7f96",  # predecessor pin
            "sha256:987a9ea2755c6d2f562eeedb78df8be9db4e1758f9dd2de12f9cabc0d6537536",
        ),
    },
}
# The reviewed census re-pin changes the test-fixture census test only.
_CENSUS_REPIN_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:644ced826c6d55e8398cddb5a3065500ffba88172ea1441d13cbb22465922324",  # predecessor pin
            "sha256:6715d2e5aa779c5be7ef39fb981e75e9bf9e759ae4178e66b950bd8cf5e3de1e",
        ),
    },
}
# The symbol-closure import index re-pins the two census tests and adds two
# cases to the cumulative polish-prefix test.
# The unreviewed proven-absence replay re-pins the test-fixture census and adds two
# cases to the cumulative polish-prefix test.
_ABSENCE_REPLAY_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:6fa483685a4e4ff45cdd4df9a4bb2b15e997e8e187c1d90199e8542854c0b2ff",  # predecessor pin
            "sha256:6512cf436faff923e06cf0c63170b60e14978ec4d1f8c902c1fb7ed8d34ab0a8",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:5c01bd90be32dbab115f33c394975e162a079746595fca90246ec495fb064c3d",  # predecessor pin
            "sha256:07087bebb0840229c7653b00db998499f29979e4c8d38e1eada6a36df0950798",
        ),
    },
    "vstd-test-polish-regressions": {
        "tests/test_package_polish_cumulative_graph.py": (
            "sha256:f3170fee16381acb0af10171703a71b9a920678a850fba87b70084fa37de8113",  # predecessor pin
            "sha256:21efd4e173a7972d92c853ef7c5f4803f68b2e70fb3cf8b079c597b8728c11bb",
        ),
    },
}


# The joined closed-effect audit appends its cases to the admission refutation test and
# re-pins the two census tests.
# The computed-name write bound and three readings change the admission refutation test and
# two helper tests and re-pin the two census tests (agent-added, Claude 2026-12-27, not yet
# read by Tyler).
_WRITE_BOUND_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_namespace_refutation.py": (
            "sha256:2e3eadc9aa65b28cfc800f8c18ae816e4d76190e06646583a0bb88cf225c0a9b",  # predecessor pin
            "sha256:4899766ca1309a80981b81c26772b578ea92c2697764e5121a28bcb9cafaa584",
        ),
        "tests/test_namespace_refutation_admission.py": (
            "sha256:148ff9d8554d7065d706d268064b66aaa8c7b9ea45355cbeaa4c66ce9703f567",  # predecessor pin
            "sha256:c6be641618d96437efed4947a66f32d57ce02759f3fd1e8b97b8d6965e3261be",
        ),
        "tests/test_package_namespace_migration.py": (
            "sha256:7d8d06b573b6fb70e6b642f17fb28c5e2877c57dc0b0b19d004afbf55d91d242",  # predecessor pin
            "sha256:cb6ac73904a08f22a61d8f0a436451d6ff47f9a26426382f8a9cc59a8e3ad88e",
        ),
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:8ab6a8763649ebb8cf0f45492bab3e4117cc2972e4cd31f406e232c00dc65cfe",  # predecessor pin
            "sha256:56d6172284aafdbc417e99307d50ab09828d09fa71dbac3e8d65c1b1309a45d5",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:350469c7bd86d2b241ac01cdca10bb2154a6506e7d09918b7f21168b964ab5a0",  # predecessor pin
            "sha256:0a81890ecaae2a9cf0354168e44f1bc24e490450388c7d1338af73366e76cbbb",
        ),
    },
}

# The speed work changes the admission refutation test and re-pins the two census tests
# (agent-added, Claude 2026-12-27, not yet read by Tyler).
_SPEED_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_namespace_refutation_admission.py": (
            "sha256:c6be641618d96437efed4947a66f32d57ce02759f3fd1e8b97b8d6965e3261be",  # predecessor pin
            "sha256:62647c60fe32a21423705435be55f3de51552434438a3915c12eda5e8a87b55d",
        ),
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:56d6172284aafdbc417e99307d50ab09828d09fa71dbac3e8d65c1b1309a45d5",  # predecessor pin
            "sha256:3abb01a5b8da7c429a26cdaa656e5fa6efc0fb7630ebac6555a068139ce197f3",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:0a81890ecaae2a9cf0354168e44f1bc24e490450388c7d1338af73366e76cbbb",  # predecessor pin
            "sha256:e7c845dbd24f91b1229b0a168de586a65888315132115612a09d85bf9b671153",
        ),
    },
}

# The static-probe rewrite of the saved-result tests, and the re-pinned census tests
# (agent-added, Claude 2026-12-27, not yet read by Tyler).
_STATIC_PROBE_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_namespace_refutation_admission.py": (
            "sha256:62647c60fe32a21423705435be55f3de51552434438a3915c12eda5e8a87b55d",  # predecessor pin
            "sha256:73e0bedbb074df96644e5e54841318954774ec0d56ea97daaaff0c15e4fd1ee3",
        ),
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:3abb01a5b8da7c429a26cdaa656e5fa6efc0fb7630ebac6555a068139ce197f3",  # predecessor pin
            "sha256:aca06f6e9ef7994ab9ab6b80e3234595f00db0fb44790f0f70fc949dd6ecd713",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:e7c845dbd24f91b1229b0a168de586a65888315132115612a09d85bf9b671153",  # predecessor pin
            "sha256:a155c83c5cf66dbdf7de376327b88b8f35f8555767197f8656fbe4014d65ae58",
        ),
    },
}

_JOINED_AUDIT_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_namespace_refutation_admission.py": (
            "sha256:8f730216ba2eb8a68dfc3be46d4238d6e32f744ac7a51cfb4b2b1bd525a2ab42",  # predecessor pin
            "sha256:592a03d97a05b52f1e665ce17b793cce33892faea9373f52e6a495949e8dce66",
        ),
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:6512cf436faff923e06cf0c63170b60e14978ec4d1f8c902c1fb7ed8d34ab0a8",  # predecessor pin
            "sha256:dd0a123411f6268c98159f9fc3f17fbc990eaf01ff9c421c5fb4ffeb7af15019",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:07087bebb0840229c7653b00db998499f29979e4c8d38e1eada6a36df0950798",  # predecessor pin
            "sha256:eae6e6c385db70dd32eb3bfb0a5fdccdc1d482fcacda4cc13d87b3ec358a28a6",
        ),
    },
}


# The joined audit's soundness repair and presets change the admission refutation test and
# re-pin the two census tests (agent-added, Claude 2026-12-26, not yet read by Tyler).
_PRESET_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_namespace_refutation_admission.py": (
            "sha256:592a03d97a05b52f1e665ce17b793cce33892faea9373f52e6a495949e8dce66",  # predecessor pin
            "sha256:148ff9d8554d7065d706d268064b66aaa8c7b9ea45355cbeaa4c66ce9703f567",
        ),
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:dd0a123411f6268c98159f9fc3f17fbc990eaf01ff9c421c5fb4ffeb7af15019",  # predecessor pin
            "sha256:8ab6a8763649ebb8cf0f45492bab3e4117cc2972e4cd31f406e232c00dc65cfe",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:eae6e6c385db70dd32eb3bfb0a5fdccdc1d482fcacda4cc13d87b3ec358a28a6",  # predecessor pin
            "sha256:350469c7bd86d2b241ac01cdca10bb2154a6506e7d09918b7f21168b964ab5a0",
        ),
    },
}

_IMPORT_INDEX_DECLARATION_CARRIES = {
    "vstd-test-namespace-admission-regressions": {
        "tests/test_package_semantic_ownership_tests_fixtures.py": (
            "sha256:6715d2e5aa779c5be7ef39fb981e75e9bf9e759ae4178e66b950bd8cf5e3de1e",  # predecessor pin
            "sha256:6fa483685a4e4ff45cdd4df9a4bb2b15e997e8e187c1d90199e8542854c0b2ff",
        ),
        "tests/test_package_semantic_review_partitions.py": (
            "sha256:ba4fc5ae101e6bbd56e98c7999c1633448a8b3d74dbc519e0ae6c6a30e084e0c",  # predecessor pin
            "sha256:5c01bd90be32dbab115f33c394975e162a079746595fca90246ec495fb064c3d",
        ),
    },
    "vstd-test-polish-regressions": {
        "tests/test_package_polish_cumulative_graph.py": (
            "sha256:aace6dc986f61a7aaa6b221f7d54510e1f3f9cfa90ddce62e1e15c870c9b3fb5",  # predecessor pin
            "sha256:f3170fee16381acb0af10171703a71b9a920678a850fba87b70084fa37de8113",
        ),
    },
}
_DECLARATION_CARRY_EPOCHS = (_MODEL_HARDWARE_LINUX_DECLARATION_CARRIES, _PROVEN_ABSENCE_DECLARATION_CARRIES,
                             _TIER4_CLOSURE_REPLAY_DECLARATION_CARRIES, _POLISH_REUSE_DECLARATION_CARRIES,
                             _SCOPED_POLISH_DECLARATION_CARRIES, _CLOSURE_MEMO_DECLARATION_CARRIES,
                             _TIER4_COUNT_DECLARATION_CARRIES, _CENSUS_REPIN_DECLARATION_CARRIES,
                             _IMPORT_INDEX_DECLARATION_CARRIES, _ABSENCE_REPLAY_DECLARATION_CARRIES,
                             _JOINED_AUDIT_DECLARATION_CARRIES, _PRESET_DECLARATION_CARRIES,
                             _WRITE_BOUND_DECLARATION_CARRIES, _SPEED_DECLARATION_CARRIES,
                             _STATIC_PROBE_DECLARATION_CARRIES)

_MODEL_HARDWARE_LINUX_DECLARATION_PRODUCER = "MODEL-3.2 Linux backend declaration carry"
_GENERATED_DECLARATION_REASON = "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."


def _declaration_carry_transitions(owner, files, prior_row=None):
    """Return the one reviewed carry epoch whose successor bytes are all current.

    An owner can appear in several epochs whose successors are all still
    current; only the epoch whose predecessors are the prior row's primary
    evidence describes the transition being carried.
    """
    matches = [epoch[owner] for epoch in _DECLARATION_CARRY_EPOCHS
               if owner in epoch and all(files.get(path) == new for path, (_old, new) in epoch[owner].items())]
    if len(matches) > 1 and type(prior_row) is dict:
        primary = (prior_row.get("classification") or {}).get(prior_row.get("kind"))
        recorded = {ref.get("path"): ref.get("sha256")
                    for ref in (primary.get("evidence", ()) if type(primary) is dict else ())}
        matches = [epoch for epoch in matches
                   if all(recorded.get(path) == old for path, (old, _new) in epoch.items())]
    return matches[0] if len(matches) == 1 else None


def _model_hardware_linux_carried_binding(prior_row, row, name, files):
    """Return the carried authored binding, or None when it does not qualify."""
    transitions = _declaration_carry_transitions(row.get("object_id"), files, prior_row)
    earlier = prior_row["obligations"].get(name) if prior_row else None
    if (transitions is None or type(earlier) is not dict or prior_row.get("object_id") != row.get("object_id")
            or type(earlier.get("reason")) is not str or not earlier["reason"]
            or earlier["reason"] == _GENERATED_DECLARATION_REASON
            or earlier["reason"].startswith("reasons.vstd:")
            or type(earlier.get("declaration")) is not dict or not earlier["declaration"]
            or any(type(value) is not str or not value or value == "NOT_ESTABLISHED"
                   for value in earlier["declaration"].values())
            or any(files.get(path) != new for path, (_old, new) in transitions.items())):
        return None
    kind = name.split("-", 1)[0]
    before, after = prior_row["classification"].get(kind), row["classification"].get(kind)
    if (type(before) is not dict or type(after) is not dict or before.get("status") != "APPLIES"
            or after.get("status") != "APPLIES" or type(before.get("reason")) is not str
            or type(after.get("reason")) is not str
            or _compiled_classification_reason("APPLIES", before["reason"])
            != _compiled_classification_reason("APPLIES", after["reason"])
            or [ref.get("path") for ref in before.get("evidence", ())]
            != [ref.get("path") for ref in after.get("evidence", ())]
            or any(files.get(ref["path"]) != ref["sha256"] for ref in after["evidence"])):
        return None
    moved = []
    for ref in earlier.get("evidence", ()):
        path, digest = ref.get("path"), ref.get("sha256")
        if path in transitions:
            if digest != transitions[path][0]:
                return None
        elif files.get(path) != digest:
            return None
        moved.append({"path": path, "sha256": files.get(path)})
    if not moved or not any(ref["path"] in transitions for ref in earlier["evidence"]):
        return None
    return {**deepcopy(earlier), "evidence": moved}


def _readopt_model_hardware_linux_declarations(root, previous, rows, files, gaps):
    """Carry authored declarations across the reviewed MODEL-3.2 source transitions."""
    for owner in sorted({owner for epoch in _DECLARATION_CARRY_EPOCHS for owner in epoch}):
        prior, row = previous.get(owner), rows.get(owner)
        if prior is None or row is None:
            continue
        transitions = _declaration_carry_transitions(owner, files, prior)
        if transitions is None:
            continue
        selected = [gap for gap in gaps if gap["object_id"] == owner
                    and (gap.get("stage"), gap.get("gap")) == ("source_semantics", "SOURCE_SEMANTICS_CHANGED")]
        if not selected or any(gap["path"] not in transitions for gap in selected):
            continue
        renewed = set()
        for name in set().union(*(gap["obligations"] for gap in selected)):
            current = row["obligations"].get(name)
            carried = _model_hardware_linux_carried_binding(prior, row, name, files)
            if (carried is None or type(current) is not dict
                    or current != {"reason": "", "evidence": [],
                                    "declaration": dict.fromkeys(carried["declaration"], "")}):
                continue
            row["obligations"][name] = carried
            renewed.add(name)
        for gap in selected:
            back = set(gap["obligations"]) & renewed
            gap["obligations"] = [name for name in gap["obligations"] if name not in back]
            if back:
                gap["readopted_obligations"] = sorted({*gap.get("readopted_obligations", ()), *back})


# Polish 4 partition source successors.  public_cli.py only admits tier "4" in its
# three tier sets, and adapters/base.py only adds the bounded coarse machine-environment
# descriptor reviewed above.  The partition reviews of both owners are source-role
# answers bound to the exact owned path set; the authored Tier-0 declarations are
# readopted only when every prior declaration is exactly that partition answer bound to
# the predecessor bytes and every owned path other than the pinned one is unchanged.
_PACKAGE_POLISH_4_PARTITION_SOURCE_SUCCESSORS = {
    "vstd-public-cli-dispatch": {
        "src/verifier/runtime/public_cli.py": (
            "sha256:1b5989d1fe5bf5d17cd97fda4bd971e126dcf832ac94381ff8c7808260b834cd",
            "sha256:a5846acb946586c5d2f97de3808f28c936562cfd85fb78f434ccd77d2c4658f0",
        ),
    },
    _ACCELERATOR_SENSOR_OWNER: {_ACCELERATOR_SENSOR_BASE: _ACCELERATOR_SENSOR_BASE_TRANSITION},
}
_PACKAGE_POLISH_4_PARTITION_PRODUCER = "Polish 4 partition source successor review"


def _readopt_polish4_partition_declarations(root, previous, rows, files, gaps, reviewed):
    """Rebind reviewed partition declarations across the pinned Polish 4 source successors."""
    partitions = package_semantic_review_partitions
    suffix = _PACKAGE_REVIEW_OBLIGATION_SUFFIXES[partitions]
    for owner, transitions in _PACKAGE_POLISH_4_PARTITION_SOURCE_SUCCESSORS.items():
        prior, row = previous.get(owner), rows.get(owner)
        if prior is None or row is None:
            continue
        spec, review = partitions._SPECS[owner], partitions._REVIEWS[owner]
        owned = set(review.owned_paths)
        if (prior.get("kind") != review.primary_kind or row.get("kind") != review.primary_kind
                or any({s[5:] for s in item["surfaces"] if s.startswith("file:")} != owned for item in (prior, row))
                or any("file:" + path in other["surfaces"] for oid, other in rows.items()
                       if oid != owner for path in owned)):
            raise ValueError("PACKAGE_POLISH4_PARTITION_OWNER_DIFFERS:" + owner)
        physical = partitions._source_evidence(root, review.owned_paths)
        if physical != [{"path": path, "sha256": files.get(path)} for path in review.owned_paths]:
            raise ValueError("PACKAGE_POLISH4_PARTITION_SOURCE_DIFFERS:" + owner)
        if any(files.get(path) != new for path, (_old, new) in transitions.items()):
            continue
        predecessor = [{"path": ref["path"], "sha256": transitions[ref["path"]][0]
                        if ref["path"] in transitions else ref["sha256"]} for ref in physical]
        refs = {ref["path"]: ref for ref in physical}
        selected = [gap for gap in gaps if gap["object_id"] == owner
                    and (gap["stage"], gap["gap"]) == ("source_semantics", "SOURCE_SEMANTICS_CHANGED")]
        if not selected or {gap["path"] for gap in selected} != set(transitions):
            continue
        # A source-role cell is readopted only when the prior answer is exactly the
        # partition answer for the predecessor bytes; a cell already rebound by
        # another reviewed route must equal the same partition answer.
        markers = [{"status": "UNRESOLVED", "evidence": [], "reason":
                    f"Reopened: the semantics of {path} changed after this answer was reviewed, "
                    "so it is not inherited and must be reviewed again."} for path in transitions]
        old_refs = {ref["path"]: ref for ref in predecessor}
        cells = {}
        for kind in partitions.REVIEW_KINDS:
            status, reason, ref_paths = partitions._cell(spec, review, kind)
            expected = {"status": status, "reason": _compiled_classification_reason(status, reason),
                        "evidence": [refs[path] for path in ref_paths]}
            current = row["classification"].get(kind)
            prior_answer = {**expected, "evidence": [old_refs[path] for path in ref_paths]}
            raw_expected = {**expected, "reason": reason}
            if (status not in ("APPLIES", "DOES_NOT_APPLY")
                    or prior["classification"].get(kind) != prior_answer
                    or (current not in (expected, raw_expected, prior_answer) and current not in markers)):
                raise ValueError("PACKAGE_POLISH4_PARTITION_CLASSIFICATION_DIFFERS:" + owner + ":" + kind)
            if current != expected:
                cells[kind] = expected
        reopened = set().union(*(gap["obligations"] for gap in selected))
        bindings = {}
        for name, declaration in partitions._declarations(spec, review).items():
            kind = name.split("-", 1)[0]
            expected = {"reason": partitions._reason(spec, review, kind) + suffix,
                        "evidence": deepcopy(physical), "declaration": dict(declaration)}
            blank = {"reason": "", "evidence": [], "declaration": dict.fromkeys(declaration, "")}
            if (prior["obligations"].get(name) != {**expected, "evidence": predecessor}
                    or row["obligations"].get(name) != blank or name not in reopened):
                raise ValueError("PACKAGE_POLISH4_PARTITION_DECLARATION_DIFFERS:" + owner + ":" + name)
            bindings[name] = expected
        if partitions._source_evidence(root, review.owned_paths) != physical:
            raise ValueError("PACKAGE_POLISH4_PARTITION_SOURCE_CHANGED:" + owner)
        for kind, cell in cells.items():
            row["classification"][kind] = cell
            _remember_reviewed_classification(reviewed, owner, kind, cell, _PACKAGE_POLISH_4_PARTITION_PRODUCER)
        row["obligations"].update(deepcopy(bindings))
        for gap in selected:
            gap["classifications"] = sorted(set(gap["classifications"]) - set(cells))
            gap["readopted_classifications"] = sorted(set(gap.get("readopted_classifications", ())) | set(cells))
            renewed = set(gap["obligations"]).intersection(bindings)
            gap["obligations"] = sorted(set(gap["obligations"]) - renewed)
            gap["readopted_obligations"] = sorted(set(gap.get("readopted_obligations", ())) | renewed)

# Polish 4 semantic-ownership policy declarations.  The POLICY classification of this
# owner is already rebound by the reviewed primary transition 9554f7e7 -> 9f07818f
# (package_semantic_ownership.py ce67bff4 -> 4cab4a72).  Its three authored POLICY
# declarations are carried only when each prior binding is complete, bound to exactly
# the predecessor bytes of the one changed path and the current bytes of every other
# evidence path, and the current row holds the blank reopening for that obligation.
_PACKAGE_POLISH_4_POLICY_DECLARATION_SUCCESSOR = (
    "vstd-package-semantic-ownership-policy",
    "src/verifier/runtime/package_semantic_ownership.py",
    ("sha256:ce67bff41f2c4d506348e6d25fefbd2437033d52d2bbadf5b0751949a0a8712b",
     "sha256:4cab4a72fb5e958731e938d1191f9bbd1864ce14d10f3a96a3b38e402dee3ddb"),
    ("sha256:9554f7e7f67942e8aad59a432774173691ab2cccb4bd2303c4ccbe2edb6cc72a",
     "sha256:9f07818ff057b3ad153df2280fdd7a87ea151a5d87ab6736404dbb273661ea56"),
)


# The Tier 4 import-closure reasons epoch: package_semantic_ownership.py maps the
# successor launch denominator (5555f388 -> 78696bc2) and the POLICY classification
# is rebound by the reviewed primary transition aa668d5a -> 53eb09ab.  The same
# complete-prior-binding rules carry its three authored POLICY declarations.
_PACKAGE_TIER4_CLOSURE_POLICY_DECLARATION_SUCCESSOR = (
    "vstd-package-semantic-ownership-policy",
    "src/verifier/runtime/package_semantic_ownership.py",
    ("sha256:5555f388e658daef0fb5d2d661bc673c7d0097904a44c726e7fd824d3a7f0187",
     "sha256:78696bc29285fd18b0bcbd4fe469b588110f82769e1c702d4049dc3e1ad3a3fc"),
    ("sha256:aa668d5a439f16048c9bfa611b03afca21ad02aa7429a8d9adb38478f7ad995b",
     "sha256:53eb09abb9dcb2043bd4fbefb90be735e06c27dbc9e0d35054a1e09834d989c3"),
)
_PACKAGE_POLICY_DECLARATION_SUCCESSORS = (
    _PACKAGE_POLISH_4_POLICY_DECLARATION_SUCCESSOR,
    _PACKAGE_TIER4_CLOSURE_POLICY_DECLARATION_SUCCESSOR,
)


def _readopt_polish4_policy_declarations(root, previous, rows, files, gaps):
    """Carry the reviewed POLICY declarations across the pinned ownership-policy successor."""
    successor = next((entry for entry in _PACKAGE_POLICY_DECLARATION_SUCCESSORS
                      if files.get(entry[1]) == entry[2][1]), None)
    if successor is None:
        return
    owner, path, (old_sha, new_sha), (old_cell, new_cell) = successor
    prior, row = previous.get(owner), rows.get(owner)
    if prior is None or row is None or files.get(path) != new_sha:
        return
    if bytes_digest((root / path).read_bytes()) != new_sha:
        raise ValueError("PACKAGE_POLISH4_POLICY_DECLARATION_SOURCE_CHANGED")
    selected = [gap for gap in gaps if gap["object_id"] == owner
                and (gap["stage"], gap["gap"]) == ("source_semantics", "SOURCE_SEMANTICS_CHANGED")]
    if (len(selected) != 1 or selected[0]["path"] != path
            or value_digest(prior["classification"].get("POLICY")) != old_cell
            or value_digest(row["classification"].get("POLICY")) != new_cell
            or prior.get("surfaces") != row.get("surfaces")):
        return
    gap = selected[0]
    bindings = {}
    for name in sorted(set(gap["obligations"])):
        if not name.startswith("POLICY-"):
            continue
        binding = prior["obligations"].get(name)
        current = row["obligations"].get(name)
        if (type(binding) is not dict or set(binding) != {"reason", "evidence", "declaration"}
                or type(binding["declaration"]) is not dict or not binding["declaration"]
                or any(type(value) is not str or not value.strip() or value == "NOT_ESTABLISHED"
                       for value in binding["declaration"].values())
                or type(binding["reason"]) is not str or not binding["reason"].strip()
                or binding["reason"].startswith("objects.vstd ")
                or current != {"reason": "", "evidence": [],
                               "declaration": dict.fromkeys(binding["declaration"], "")}):
            raise ValueError("PACKAGE_POLISH4_POLICY_DECLARATION_DIFFERS:" + name)
        evidence = []
        for ref in binding["evidence"]:
            expected = old_sha if ref["path"] == path else files.get(ref["path"])
            if ref["sha256"] != expected or "file:" + ref["path"] not in row["surfaces"]:
                raise ValueError("PACKAGE_POLISH4_POLICY_DECLARATION_EVIDENCE_DIFFERS:" + name)
            evidence.append({"path": ref["path"], "sha256": files[ref["path"]]})
        if path not in {ref["path"] for ref in evidence}:
            raise ValueError("PACKAGE_POLISH4_POLICY_DECLARATION_EVIDENCE_DIFFERS:" + name)
        bindings[name] = {**deepcopy(binding), "evidence": evidence}
    if not bindings:
        return
    row["obligations"].update(bindings)
    gap["obligations"] = sorted(set(gap["obligations"]) - set(bindings))
    gap["readopted_obligations"] = sorted(set(gap.get("readopted_obligations", ())) | set(bindings))

# A hand-reviewed line-cited answer whose cited span is byte-identical in the successor.
# self_polish_estate.py changed only MAX_FILE_BYTES (32 MiB to 64 MiB) at line 45; the
# cited validate_applicability_ledger span 1342-1416 is unchanged.
_LINE_CITED_SOURCE_SUCCESSORS = {
    ("vstd-source-provenance-observer", "VERIFIER"): (
        "sha256:c2e3908068d52c56f688877fb5852e254f20743514ae257bf07dba5b814f3903",
        "src/verifier/runtime/self_polish_estate.py",
        ("sha256:48aa2fdc9ccc4c334f3512b38303ec08b95f0113dc7745c213808d73c579c7a2",
         "sha256:1a26bc07350ef53ce9d656b0d320384b610084cefda3d7c023782086fbab0305"),
        (1342, 1416, "sha256:166299d17a63cc3dc4c70d302382c5c164fd90b3376b11a6c9b8fe2aeaf1291a"),
    ),
    # The fail-closed FINBOT endpoint changes one condition in each consequence
    # graph (namespace_consequences.py line 557, its Node mirror line 101); the
    # line count is unchanged.  GRAPH cites namespace_consequences.py 22-28,
    # 413-444 and 685, which are byte-identical; RECEIPT cites only
    # namespace_refutation.py, which did not change.  Neither answer depends on
    # which endpoints are typed financial.
    ("vstd-namespace-rule-engine", "GRAPH"): (
        "sha256:41ac9bfd25e2d0574ecbc7859f0340fcb470836e6ff052afdadf890d6941c692",
        (("src/verifier/runtime/namespace_consequences.py",
          "sha256:ab4f3117aa3e4ab5911b38e0541b01a859dda0af50ea4b6393b6116f94e5a993",  # predecessor pin
          "sha256:b7d6970ae65d17f4d693b295022383d934493da797c4da8166dd720fe5be3c72",
          ((22, 28, "sha256:f056ddfa5db0f1aa556b3e40c9af6ad68e963c0ded32c473310693e444f0a08a"),
           (413, 444, "sha256:7d2d836f2d8a7d4cb4f56db292e5f6181c5a752620244efcf960aca55bd9be6d"),
           (685, 685, "sha256:55032e964d0932351e5d185269281b171a3a09b08b286e661ea470323c82eb4d"))),
         ("src/verifier/runtime/namespace_consequences.mjs",
          "sha256:7f9bcaf6caf8ee27c0ef7b351706e344345f9729589c138dc8790fdbf7e19f82",  # predecessor pin
          "sha256:c31b93f5b32bbcb935649b29ef284b2e2a41290cc91f200f91ed9a432e7444e3", ())),
    ),
    ("vstd-namespace-rule-engine", "RECEIPT"): (
        "sha256:a051edd87c04ed9b85ab7ef9ec294ac74f483d665bf17ce40528fe9111180a4b",
        (("src/verifier/runtime/namespace_consequences.py",
          "sha256:ab4f3117aa3e4ab5911b38e0541b01a859dda0af50ea4b6393b6116f94e5a993",  # predecessor pin
          "sha256:b7d6970ae65d17f4d693b295022383d934493da797c4da8166dd720fe5be3c72", ()),
         ("src/verifier/runtime/namespace_consequences.mjs",
          "sha256:7f9bcaf6caf8ee27c0ef7b351706e344345f9729589c138dc8790fdbf7e19f82",  # predecessor pin
          "sha256:c31b93f5b32bbcb935649b29ef284b2e2a41290cc91f200f91ed9a432e7444e3", ())),
    ),
}
_LINE_CITED_SOURCE_SUCCESSOR_PRODUCER = "line-cited source successor review"


def _line_cited_source_successor(root, prior_cell, files, key):
    """Return the prior answer rebound to the reviewed successor, or None."""
    entry = _LINE_CITED_SOURCE_SUCCESSORS.get(key)
    if entry is None or type(prior_cell) is not dict or value_digest(prior_cell) != entry[0]:
        return None
    changes = _line_cited_source_changes(entry)
    old_by_path = {}
    for path, old_sha, new_sha, spans in changes:
        raw = (root / path).read_bytes()
        if files.get(path) != new_sha or bytes_digest(raw) != new_sha:
            return None
        lines = raw.splitlines(keepends=True)
        if any(bytes_digest(b"".join(lines[first - 1:last])) != span_digest
               for first, last, span_digest in spans):
            return None
        old_by_path[path] = old_sha
    evidence = []
    for ref in prior_cell["evidence"]:
        expected = old_by_path.get(ref["path"], files.get(ref["path"]))
        if ref["sha256"] != expected:
            return None
        evidence.append({"path": ref["path"], "sha256": files[ref["path"]]})
    if not set(old_by_path) <= {ref["path"] for ref in evidence}:
        return None
    return {**deepcopy(prior_cell), "evidence": evidence}


def _line_cited_source_changes(entry):
    """Normalize one entry to (path, old, new, spans) tuples."""
    if len(entry) == 4:
        _, path, (old_sha, new_sha), span = entry
        return ((path, old_sha, new_sha, (span,)),)
    return entry[1]


def _readopt_line_cited_source_successors(root, previous, rows, files, gaps, reviewed):
    for (owner, kind), entry in _LINE_CITED_SOURCE_SUCCESSORS.items():
        paths = {change[0] for change in _line_cited_source_changes(entry)}
        selected = [gap for gap in gaps if gap["object_id"] == owner and kind in gap["classifications"]]
        if (not selected or len(selected) != len(paths) or {gap["path"] for gap in selected} != paths
                or any((gap.get("stage"), gap.get("gap")) != ("source_semantics", "SOURCE_SEMANTICS_CHANGED")
                       for gap in selected)
                or owner not in previous or owner not in rows):
            continue
        markers = [{"status": "UNRESOLVED", "evidence": [],
                    "reason": f"Reopened: the semantics of {gap['path']} changed after this answer was reviewed, "
                              "so it is not inherited and must be reviewed again."} for gap in selected]
        if rows[owner]["classification"].get(kind) not in markers:
            continue
        answer = _line_cited_source_successor(root, previous[owner]["classification"].get(kind), files, (owner, kind))
        if answer is None:
            continue
        rows[owner]["classification"][kind] = answer
        _remember_reviewed_classification(reviewed, owner, kind, answer, _LINE_CITED_SOURCE_SUCCESSOR_PRODUCER)
        for gap in selected:
            gap["classifications"] = [item for item in gap["classifications"] if item != kind]
            gap["readopted_classifications"] = sorted({*gap.get("readopted_classifications", ()), kind})


def _apply_registered_document_policy_denials(
    root: Path, rows: dict[str, dict[str, Any]], previous: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str], consequence_graph: dict[str, Any] | None, reason_selection: Any,
    *, requests: tuple[tuple[str, str], ...], legacy: tuple[bool, bool, bool],
    current_source_profile: bool, selection_namespace: dict[str, Any] | None = None,
    reviewed_classifications: dict | None = None,
) -> None:
    provider = package_original_kind_catalog.repository_assets
    requested = provider.document_policy_requested_scopes(requests, legacy)
    retained = provider.document_policy_active_scopes(previous)
    selected = set(requested) | set(retained)
    if not selected:
        return
    if not current_source_profile:
        raise ValueError("DOCUMENT_POLICY_REVIEW_AND_SOURCE_PROFILE_REQUIRED")
    # Compile every selected cohort from the same opening rows. A refusal in
    # a later cohort cannot leave an earlier cohort applied.
    inventory_owner = "vstd-documentation-derived-metadata"
    inventory_primary = None
    review_rows = rows
    if provider._SOURCE_INVENTORY_SCOPE in selected:
        inventory_primary = provider.source_inventory_primary_for_refresh(root, previous, rows, files)
        if inventory_primary is not None:
            owner = rows[inventory_owner]
            review_rows = {**rows, inventory_owner: {**owner, "classification": {
                **owner["classification"], "DATA": inventory_primary,
            }}}
    prdel_owner = provider._PRDEL_PROFILE_OWNER
    prdel_opening = None
    if provider._PRDEL_PROFILE_SCOPE in selected:
        prdel_opening = _replay_prdel_partition_opening(root, rows, previous, files)
        if prdel_opening is not None:
            review_rows = {**review_rows, prdel_owner: prdel_opening}
    compiled = [
        provider.compile_document_policy_denials(
            root, review_rows, files, consequence_graph, reason_selection, scope=scope,
            selection_namespace=selection_namespace,
        )
        for scope in provider.document_policy_cohorts() if scope in selected
    ]
    if prdel_opening is not None:
        # The namespace already holds this row, so publish the reviewed maps in place.
        rows[prdel_owner].update(
            classification=prdel_opening["classification"],
            obligations=prdel_opening["obligations"],
        )
        documentary = provider._DOCUMENT_POLICY_CASES[provider._PRDEL_PROFILE_SCOPE]["role_boundaries"]
        for kind, decision in prdel_opening["classification"].items():
            if kind not in documentary:
                _remember_reviewed_classification(reviewed_classifications, prdel_owner, kind, decision, "partition source review")
    if inventory_primary is not None:
        rows[inventory_owner]["classification"]["DATA"] = inventory_primary
        _remember_reviewed_classification(reviewed_classifications, inventory_owner, "DATA", inventory_primary, "inventory primary")
    for decisions in compiled:
        for owner, answers in decisions.items():
            rows[owner]["classification"].update(answers)
            if reviewed_classifications is not None:
                for kind, decision in answers.items():
                    _remember_reviewed_classification(reviewed_classifications, owner, kind, decision, "document policy")


_CLOSED_PYTHON_ORIGINAL_KIND_DENIALS: dict[str, dict[str, Any]] = {
    "vstd-domain-carrier-protocols": {
        "before_row": "sha256:4e02e0e6d1f19c293e25c2a1aa04f6427b1af6b54101836cbcfd123888ae775b",
        "pins": {
            "src/verifier/domains/carriers.py": "sha256:d0b6db3d6a2edba0278ac358d400949c5bbfed71b2c62a0e938d12b492173420",
        },
        "kinds": (
            "ACTOR", "AGENT", "BENCH", "BOT", "COLLECTIVE", "DATA", "ENV", "EVENT",
            "GRAPH", "HARDWARE", "HUMAN", "HYPER", "IDENTITY", "OWNER", "RECEIPT",
            "ROLE", "SIM", "SPACE", "TOKEN", "TRAIN",
        ),
        "summary": "The pure-Python carrier module defines serialization helpers for declared domain shapes",
    },
    "vstd-domain-specification-catalog": {
        "before_row": "sha256:3ebf2a8507ef6e7cae3d6c868fa89cb3c63e797ba95be398c3767787cfbd0892",
        "pins": {
            "src/verifier/domains/catalog.py": "sha256:8a1d8e0d61857289c4658399ce5851767703d3dcc251d8dc9d07ba8db9ddbc0a",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind not in ("DATA", "GRAPH")
        ),
        "summary": "The pure-Python domain catalog module validates domain records against static schemas",
    },
    "vstd-hardware-ownership-eligibility": {
        "before_row": "sha256:94ef9ac3e30774fa76333e8c6e15ea10dba362a7283712092960481ba468c860",
        "pins": {
            "src/verifier/domains/contracts/accountability.py": "sha256:eebf93431bf63b91df1188e7344196a27e2e1c7c24f44936fa273a88c74e63e1",
        },
        "kinds": (
            "ARCH", "BENCH", "COLLECTIVE", "DATA", "ENV", "EVENT", "HARNESS", "HYPER",
            "IDENTITY", "MODEL", "ROLE", "SPACE", "TIME", "TOKEN", "TRAIN",
        ),
        "summary": "The pure-Python hardware accountability verifier checks declared ownership records",
    },
    "vstd-independence-projection-policy": {
        "before_row": "sha256:dc6573e16d5986ab8fe411938167e57f1151f0217af2c820a6e0b98620e10f65",
        "pins": {
            "src/verifier/domains/contracts/independence_projection.py": "sha256:4757231ea616dfeca1701ee13a87b7ee34497a9417798bfd17276187f220d9a8",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind != "VERIFIER"
        ),
        "summary": "The pure-Python independence projection module evaluates separation contracts",
    },
    "vstd-mainstay-certificate-engine": {
        "before_row": "sha256:2d7bdc661babd7f3e3218ea69c761a22359389d8633bd738ea3f5cf611deb629",
        "pins": {
            "src/verifier/domains/mainstay_certification.py": "sha256:b9d918a3da127c822a828df07fcd972d341cf60754974f7a5f3776a134c14920",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind not in ("HARNESS", "MODEL", "RECEIPT", "VERIFIER")
        ),
        "summary": "The pure-Python mainstay verifier checks declared certificate and profile records",
    },
    "vstd-native-child-link-assessor": {
        "before_row": "sha256:4b8adca6235ad711340521744e9a4094251f3f5b8005de77222609269b0ef5c4",
        "pins": {
            "src/verifier/domains/contracts/native_child_links.py": "sha256:0924fca6503e75510766fb868bbc82069ea6daa4efa403b889eea848ec4a535a",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind not in ("GRAPH", "RECEIPT", "SIM", "VERIFIER")
        ),
        "summary": "The pure-Python native child-link assessor validates parent-child binding records",
    },
    "vstd-retained-model-training-arithmetic": {
        "before_row": "sha256:9c5679dca4dfed3725d3feb321eb0133f7de0ce3ad266f15b502a644c1b52b74",
        "pins": {
            "src/verifier/domains/numerical.py": "sha256:ea6f105e65b2d4d6de530e2ae840c5ffaa4f8ae892a114855554eef70a089981",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind not in ("ARCH", "MODEL", "TRAIN", "VERIFIER")
        ),
        "summary": "The pure-Python numerical verifier checks arithmetic and bounded tensor claims",
    },
    "vstd-reviewed-singleton-projection-policy": {
        "before_row": "sha256:82f58ab341636a1e726b726078566268a677bd3e81ea7d7a09e5f227d88ade0f",
        "pins": {
            "src/verifier/domains/contracts/reviewed_singleton_projections.py": "sha256:8bae476a9b1be52aad88bec041f375f43b35e796d5deabe26171d858aac24995",
            "src/verifier/domains/contracts/reviewed_singleton_projections_batch04_06.py": "sha256:1c806915594a113fcd2292a43a5947110c42f16da935b2f7333b5286f946a826",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind not in ("GRAPH", "VERIFIER")
        ),
        "summary": "The pure-Python singleton projection modules check bounded single-subject mappings",
    },
    "vstd-selected-digest-verifier": {
        "before_row": "sha256:c9ddd26e999d9551d24cf370cf411368249cff2544d4b1c299fa9e15ae302d98",
        "pins": {
            "src/verifier/interoperability/selected_execution.py": "sha256:313d2bbd01392c7b2792b37f8c82454e117a17436e496cd246997dfd275e7920",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind not in ("RECEIPT", "TOKEN", "VERIFIER")
        ),
        "summary": "The pure-Python selected-execution verifier checks digest and payload consistency",
    },
    "vstd-selected-native-context-assessor": {
        "before_row": "sha256:de3732b22fb584cdcfe122bc53a4f2aad4d2f7dbf1fbb97bb0cc9c85674627f6",
        "pins": {
            "src/verifier/domains/contracts/selected_native_contexts.py": "sha256:90d280bbd1a4579b249e50a41533db65bbd306fddf80a4327f920b05f88dd4d6",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind not in ("GRAPH", "HYPER", "RECEIPT", "VERIFIER")
        ),
        "summary": "The pure-Python selected-context assessor checks bound runtime context records",
    },
    "vstd-spacetime-capability-measurement": {
        "before_row": "sha256:dbfc307876a1c6f63804fd81431443f44c870d1d939f949dde8574a874ff98c9",
        "pins": {
            "src/verifier/domains/contracts/spacetime_profiles.py": "sha256:b203e6e8a17fa014a6e0ea3810976eefb6005f995698334c05f3f06e6103dc47",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind not in ("GRAPH", "HYPER", "SPACE", "TIME", "VERIFIER")
        ),
        "summary": "The pure-Python spacetime profile module checks declared capability records",
    },
    "vstd-typed-facet-verifier": {
        "before_row": "sha256:a00db00ac66fad00e4c882ca9476314d4bbe520bf9bf802f9c33406cdb097f14",
        "pins": {
            "src/verifier/domains/contracts/typed_facets.py": "sha256:9a90258e2ca02271bf4aa980709d595e338ceff095657401a65d14b29bd8c516",
        },
        "kinds": tuple(
            kind for kind in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
            if kind not in ("GRAPH", "RECEIPT", "VERIFIER")
        ),
        "summary": "The pure-Python typed-facet verifier validates declared facet typing contracts",
    },
}


def _closed_python_original_kind_decision(
    owner: str, kind: str, spec: dict[str, Any],
) -> dict[str, Any]:
    """Build one source-bound non-applicability decision for a closed Python owner."""
    if kind not in package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS:
        raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_INVALID:" + owner + ":" + kind)
    reason = (
        f"{spec['summary']} and does not satisfy the {kind} role criterion; "
        f"reasons.vstd retains {kind} demand without adding this role."
    )
    if _compiled_classification_reason("DOES_NOT_APPLY", reason) != reason:
        raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_REASON_TOO_LONG:" + owner + ":" + kind)
    return {
        "status": "DOES_NOT_APPLY",
        "reason": reason,
        "evidence": [{"path": path, "sha256": sha} for path, sha in spec["pins"].items()],
    }


def _apply_closed_python_original_kind_denials(
    root: Path, rows: dict[str, dict[str, Any]], previous: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str], consequence_graph: dict[str, Any] | None, reason_selection: Any,
    *, current_source_profile: bool, reviewed_classifications: dict | None = None,
) -> None:
    """Apply audited closed-Python original-kind exclusions atomically and fail closed."""
    del reason_selection
    staged: dict[str, dict[str, dict[str, Any]]] = {}
    verified_digests: list[tuple[str, str]] = []
    for owner, spec in _CLOSED_PYTHON_ORIGINAL_KIND_DENIALS.items():
        prior = previous.get(owner)
        row = rows.get(owner)
        if prior is None or row is None:
            continue
        pins = spec["pins"]
        kinds = spec["kinds"]
        decisions = {
            kind: _closed_python_original_kind_decision(owner, kind, spec)
            for kind in kinds
        }
        is_opening = value_digest(prior) == spec["before_row"]
        is_idempotent = (
            not is_opening
            and prior.get("object_id") == owner
            and all(prior.get("classification", {}).get(kind) == decisions[kind] for kind in kinds)
        )
        if not is_opening and not is_idempotent:
            continue
        if not current_source_profile:
            raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_SOURCE_PROFILE_REQUIRED:" + owner)
        owned_paths = sorted(pins)
        row_paths = sorted(
            surface[len("file:"):]
            for surface in row.get("surfaces", ())
            if isinstance(surface, str) and surface.startswith("file:")
        )
        if row_paths != owned_paths:
            raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_OWNED_PATHS_DIFFERS:" + owner)
        owned_surfaces = {"file:" + path for path in owned_paths}
        if any(
            other_id != owner and (owned_surfaces & set(other.get("surfaces", ())))
            for other_id, other in rows.items()
        ):
            raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_SURFACE_NOT_EXCLUSIVE:" + owner)
        for path, expected_sha in pins.items():
            target = root / path
            if (files.get(path) != expected_sha or not target.is_file()
                    or bytes_digest(target.read_bytes()) != expected_sha):
                raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_SOURCE_DRIFT:" + owner + ":" + path)
            verified_digests.append((path, expected_sha))
        if consequence_graph is not None:
            if (any(owner in (edge.get("source"), edge.get("target"))
                    for edge in consequence_graph.get("edges", ()))
                    or any(effect.get("object_id") == owner
                           for effect in consequence_graph.get("effects", ()))):
                raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_CONSEQUENCE_SCOPE_DIFFERS:" + owner)
        specializations = set(row.get("specializations", ()))
        if any(kind == row.get("kind") or kind in specializations for kind in kinds):
            raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_ROLE_CONFLICT:" + owner)
        row_cls = row.get("classification", {})
        prior_cls = prior.get("classification", {})
        if is_opening:
            def _compact_non_target(cls_map: Mapping[str, Any]) -> dict[str, Any]:
                return {
                    k: (
                        {**v, "reason": _compiled_classification_reason(v["status"], v["reason"])}
                        if isinstance(v, dict)
                        and v.get("status") in ("APPLIES", "DOES_NOT_APPLY")
                        and isinstance(v.get("reason"), str)
                        else v
                    )
                    for k, v in cls_map.items()
                    if k not in decisions
                }
            if (any(kind not in row_cls
                    or row_cls[kind].get("status") != "UNRESOLVED"
                    or row_cls[kind].get("evidence") != []
                    for kind in kinds)
                    or _compact_non_target(row_cls) != _compact_non_target(prior_cls)):
                raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_PREIMAGE_DIFFERS:" + owner)
        else:
            if any(row_cls.get(kind) != decisions[kind] for kind in kinds):
                raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_RETAINED_DIFFERS:" + owner)
        staged[owner] = decisions
    for path, expected_sha in verified_digests:
        if bytes_digest((root / path).read_bytes()) != expected_sha:
            raise ValueError("CLOSED_PYTHON_ORIGINAL_KIND_SOURCE_CHANGED:" + path)
    for owner, decisions in staged.items():
        rows[owner]["classification"].update(decisions)
        if reviewed_classifications is not None:
            for kind, decision in decisions.items():
                _remember_reviewed_classification(
                    reviewed_classifications,
                    owner,
                    kind,
                    decision,
                    "closed-python original-kind review",
                )


def migrate(
    root: Path,
    document: dict,
    *,
    refresh_unresolved: bool = False,
    refresh_reviewed: bool = False,
    select_manifest_publication: bool = False,
    select_worker_protocol: bool = False,
    select_provenance_policy: bool = False,
    select_resource_measurement: bool = False,
    select_token_asset: bool = False,
    select_emulator_control: bool = False,
    select_harness_financial_classification: bool = False,
    select_harness_launch_profile: bool = False,
    advance_harness_launch_profile: bool = False,
    select_source_refresh_binding: bool = False,
    select_source_semantic_profile: bool = False,
    select_package_namespace_review: bool = False,
    select_compiled_consequence_graph: bool = False,
    select_experiment_catalog_documentary: bool = False,
    record_review_gaps: bool = False,
    review_gaps: list[dict[str, Any]] | None = None,
    reopen_source_deltas: list[dict[str, Any]] | None = None,
    install_semantic_ownership: bool = False,
    replace_structural_instance_checks: bool = False,
    retire_package_graph_instance_check: bool = False,
    select_fixture_ledger_actor_review: bool = False,
    select_explanation_schema_actor_review: bool = False,
    select_component_index_schema_actor_review: bool = False,
    select_metadata_schema_reviews: bool = False,
    select_document_policy_denials: bool = False,
    select_event_graph_document_policy_denials: bool = False,
    select_actor_hyper_document_policy_denials: bool = False,
    select_registered_document_policy_denials: tuple[tuple[str, str], ...] = (),
    reviewed_classifications: dict | None = None,
) -> dict:
    """Preserve the original contract, extend ownership, never manufacture PASS.

    ``record_review_gaps`` keeps regeneration running when the reviewed catalogs trail
    the source: an unsupported primary label stays UNRESOLVED, files added after an
    audit join their object as unreviewed (a refutation over the old set reopens),
    and a refutation that cited applicability contradicts is superseded with its
    reason kept.  Each is recorded, so the verdict stays UNKNOWN; the default refuses.
    A specialization label a review no longer supports is kept with its obligations
    and appended to ``review_gaps`` when the caller passes a list.
    ``reopen_source_deltas`` names reviewed answers whose cited source changed
    meaning; after every review has been applied they are reopened rather than
    inherited, and the source profile is built over the answers that remain.
    """
    document = expand_compact_document(document)
    document = _upgrade_current_or_pre_verifier_core_harness_binding(document)
    retained = deepcopy(package_manifest.retained_contract(document))
    retained["obligation_reason_provider"] = {
        "selection_status": "SELECTED",
        "path": "reasons.vstd",
        "sha256": bytes_digest((root / "reasons.vstd").read_bytes()),
    }
    current_representations = (
        document.get("schema_version") in package_manifest.REPRESENTATION_SCHEMAS
    )
    if current_representations:
        _validate_current_or_pre_applicability_bridge(
            root,
            document,
            refresh_reviewed=refresh_reviewed,
            select_package_namespace_review=select_package_namespace_review,
            install_semantic_ownership=install_semantic_ownership,
        )
    if (
        document.get("namespace", {}).get("objects")
        and select_source_semantic_profile
        and not (refresh_reviewed and select_package_namespace_review)
    ):
        _validate_source_semantic_refresh(root, document)
    if document.get("namespace", {}).get("extensions"):
        raise ValueError("PACKAGE_MIGRATION_CUSTOM_EXTENSIONS_REQUIRE_EXPLICIT_MERGE")
    coordinate = retained["repository"]
    retained = _validate_current_or_pre_applicability_profile(
        retained,
        expected_repository=coordinate["remote"],
        expected_revision=coordinate["revision"],
    )
    # Rebinding an explicitly selected local interpreter is not changing the
    # obligation denominator. The old bytes remain in the required backup.
    for field in ("node_reconciler",):
        selected = retained[field]
        if selected["selection_status"] == "SELECTED":
            selected["sha256"] = bytes_digest((root / selected["path"]).read_bytes())
    retain_harness = False
    if select_harness_launch_profile:
        document, retain_harness = _prepare_retained_harness_refresh(root, document)
    registry = namespace_contracts.namespace_registry()
    observed = namespace_discovery.discover(root)
    files = {row["path"]: row["sha256"] for row in observed["census"]["files"]}
    observed_paths = {row["path"] for row in observed["census"]["files"]}
    _validate_core_ownership_denominator(observed_paths)
    _validate_harness_language_ownership_denominator(observed_paths)
    by_kind = {row["object_kind"]: row["object_id"] for row in retained["objects"]}
    prior_namespace_rows = document.get("namespace", {}).get("objects", [])
    prior_ids = {row["object_id"] for row in prior_namespace_rows}
    catalog_specs_by_id = {
        spec.object_id: spec
        for spec in package_semantic_ownership.SEMANTIC_OWNERSHIP_SPECS
    }
    catalog_ids = set(catalog_specs_by_id)
    named_ids = {selection[0] for selection in _NAMED.values()}
    # A legacy named row can now share an ID with its semantic successor.  The
    # ID alone therefore no longer proves that the catalog row is installed.
    # Recognize the successor by its catalog-owned rationale and accumulated
    # roles; otherwise keep treating the row as the legacy fallback.
    selected_catalog_ids = _installed_semantic_catalog_ids(
        prior_namespace_rows,
        catalog_specs_by_id,
        permit_stale_reason=refresh_reviewed,
        namespace_document=document, files=files,
    )
    if (
        selected_catalog_ids
        and selected_catalog_ids != catalog_ids
        and not install_semantic_ownership
    ):
        raise ValueError("PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_PARTIAL")
    semantic_active = install_semantic_ownership or bool(selected_catalog_ids)
    semantic_specs = (
        package_semantic_ownership.validate_catalog(root, namespace_document=document,
            **({"qualify_current_harness_applicability": True} if retain_harness else {})) if semantic_active else ()
    )
    semantic_spec_ids = [spec.object_id for spec in semantic_specs]
    if len(semantic_spec_ids) != len(set(semantic_spec_ids)):
        raise ValueError("PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_ID_DUPLICATED")
    if semantic_active and {spec.object_id for spec in semantic_specs} != catalog_ids:
        raise ValueError("PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_CATALOG_DIFFERS")
    semantic_owners = _semantic_owner_index(semantic_specs)
    semantic_specs_by_id = {spec.object_id: spec for spec in semantic_specs}
    protected_graph_spec = semantic_specs_by_id.get("vstd-package-graph")
    protected_graph_row = (_protected_graph_compiler_row(document, files, protected_graph_spec)
                           if protected_graph_spec is not None else None)
    protected_harness_spec = semantic_specs_by_id.get("vstd-harness")
    protected_harness_row = None
    if protected_harness_spec is not None:
        protected_harness_row = (_retained_harness_compiler_row(document, protected_harness_spec, files)
                                 if retain_harness else _protected_harness_compiler_row(document, files, protected_harness_spec))
    _require_reserved_source_owners(semantic_owners, by_kind, protected_harness_spec)
    for spec in semantic_specs:
        if spec.object_id not in named_ids:
            continue
        legacy_paths = {
            path
            for path, selection in _NAMED.items()
            if selection[0] == spec.object_id
        }
        if not legacy_paths <= set(spec.owned_paths):
            raise ValueError(
                "PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_NAMED_PARTIAL"
            )
    rows = {}
    for item in tier_zero_manifest._namespace_objects(retained["objects"]):
        rows[item.object_id] = {
            **item.to_dict(),
            "specializations": [],
            "surfaces": [],
            "reason": "Retained package role: "
            + item.payload["representation_role"]
            + ". Source ownership enumerates its representation; operational truth remains a higher-tier question.",
            "classification": {},
            "obligations": {},
        }
    for identifier in sorted({selection[0] for selection in _NAMED.values()}):
        paths = tuple(
            sorted(
                path for path, selection in _NAMED.items() if selection[0] == identifier
            )
        )
        selected = _NAMED[paths[0]]
        kind, specialized = selected[1], selected[2]
        rows[identifier] = {
            "object_id": identifier,
            "kind": kind,
            # Catalog lists are module-owned constants. Returning the same list
            # would let a caller's manifest edit mutate the installed catalog.
            "specializations": list(specialized),
            "payload": {
                "representation_role": "Exact source group: " + ", ".join(paths)
            },
            "operands": {},
            "surfaces": [],
            "reason": "The exact source group has an explicit " + kind + " boundary.",
            "classification": {},
            "obligations": {},
        }
    for spec in semantic_specs:
        if spec.object_id in rows and spec.object_id not in named_ids and not (retain_harness and spec.object_id == "vstd-harness"):
            # Source registration does not authorize a retained-root rewrite.
            # Only an already applied exact reviewed owner row clears this gate.
            if not _reviewed_retained_owner_scope_installed(prior_namespace_rows, spec, namespace_document=document, files=files):
                raise ValueError("PACKAGE_MIGRATION_SEMANTIC_OWNERSHIP_ID_CONFLICT")
        if spec.object_id == "vstd-harness":
            rows[spec.object_id] = deepcopy(protected_harness_row)
            continue
        if spec.object_id == "vstd-package-graph":
            # Selected typed evidence is not a regenerable role template.
            rows[spec.object_id] = deepcopy(protected_graph_row)
            continue
        # A same-ID catalog row replaces only the generated legacy description;
        # it does not create a second object or change retained selections.  The
        # five named invocation-ledger paths are the first such transition.
        rows[spec.object_id] = {
            "object_id": spec.object_id,
            "kind": spec.primary_kind,
            "specializations": list(spec.specializations),
            "payload": {"representation_role": spec.representation_role},
            "operands": {role: list(targets) for role, targets in spec.operands},
            "surfaces": [],
            "reason": spec.necessity_reason + " Boundary: " + spec.consequence_boundary,
            "classification": {},
            "obligations": {},
        }
    if protected_graph_row is not None:
        # Instance-evidence objects (for example the marker-lineage trio) are
        # selected in the prior manifest but owned by no source catalog. Carry
        # each such prior row verbatim, as the protected graph row itself is
        # carried; downstream evidence binding still checks its digests
        # against the current census. Genuinely new or removed members still
        # fail the exact-equality check below.
        for prior_row in prior_namespace_rows:
            if prior_row["object_id"] not in rows:
                rows[prior_row["object_id"]] = deepcopy(prior_row)
        if set(rows) != prior_ids:
            raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_MEMBER_REVIEW_REQUIRED")
    else:
        rows[by_kind["GRAPH"]]["operands"]["members"].extend(
            sorted(set(rows) - {row["object_id"] for row in retained["objects"]})
        )
    if document.get("namespace"):
        missing = set(rows) - prior_ids
        unexpected = prior_ids - set(rows)
        if unexpected or (missing and not install_semantic_ownership):
            raise ValueError(
                "PACKAGE_MIGRATION_ADDITIONAL_OBJECTS_REQUIRE_EXPLICIT_MERGE"
            )
        if missing - catalog_ids:
            raise ValueError(
                "PACKAGE_MIGRATION_ADDITIONAL_OBJECTS_REQUIRE_EXPLICIT_MERGE"
            )
    owned_paths = {identifier: set() for identifier in rows}
    for surface in observed["surfaces"]:
        path = surface["path"]
        owner = _owner_for_path(path, by_kind, semantic_owners)
        if owner not in rows:
            owner = by_kind["OBJECT"]
        if protected_harness_row is not None and owner == "vstd-harness":
            if surface["surface_id"] not in protected_harness_row["surfaces"]:
                raise ValueError("PACKAGE_MIGRATION_PROTECTED_HARNESS_SURFACE_REVIEW_REQUIRED")
        elif protected_graph_row is not None and owner == "vstd-package-graph":
            if surface["surface_id"] not in protected_graph_row["surfaces"]:
                raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_SURFACE_REVIEW_REQUIRED")
        elif surface["surface_id"] not in rows[owner]["surfaces"]:
            rows[owner]["surfaces"].append(surface["surface_id"])
        owned_paths[owner].add(path)
    files = {row["path"]: row["sha256"] for row in observed["census"]["files"]}
    previous = {
        row["object_id"]: row
        for row in document.get("namespace", {}).get("objects", [])
    }
    selected_named_metadata_transitions: set[str] = set()
    if current_representations:
        for object_id in _PRE_APPLICABILITY_NAMED_METADATA_TRANSITIONS:
            prior = previous.get(object_id)
            current = rows.get(object_id)
            if prior is None or current is None:
                continue
            selected = _select_named_metadata_transition(
                object_id,
                prior,
                current_payload=current["payload"],
                current_reason=current["reason"],
                refresh_reviewed=refresh_reviewed,
                select_package_namespace_review=select_package_namespace_review,
            )
            if not selected:
                continue
            exact_paths = {
                path
                for path, named in _NAMED.items()
                if named[0] == object_id
            }
            if owned_paths.get(object_id) != exact_paths:
                raise ValueError(
                    "PACKAGE_MIGRATION_PREDECESSOR_SURFACES_DIFFER:" + object_id
                )
            selected_named_metadata_transitions.add(object_id)
    package_review_refresh = (
        _package_review_refresh_catalog()
        if refresh_reviewed and select_package_namespace_review
        else {}
    )

    def refresh_references(references: list[dict[str, str]]) -> list[dict[str, str]]:
        # Refresh selected paths only. Missing paths remain stale, and an empty
        # selection stays empty. Copying the whole source census into each new
        # question both invents evidence selection and exhausts manifest bounds.
        return [
            {"path": ref["path"], "sha256": files.get(ref["path"], ref["sha256"])}
            for ref in references
        ]

    for identifier, row in rows.items():
        if protected_harness_row is not None and identifier == "vstd-harness":
            observed_harness_surfaces = {surface["surface_id"] for surface in observed["surfaces"]
                if _owner_for_path(surface["path"], by_kind, semantic_owners) == identifier}
            if (observed_harness_surfaces != set(protected_harness_row["surfaces"])
                    or owned_paths[identifier] != set(protected_harness_spec.owned_paths)):
                raise ValueError("PACKAGE_MIGRATION_PROTECTED_HARNESS_SURFACE_REVIEW_REQUIRED")
            continue
        if protected_graph_row is not None and identifier == "vstd-package-graph":
            observed_graph_surfaces = {surface["surface_id"] for surface in observed["surfaces"]
                if _owner_for_path(surface["path"], by_kind, semantic_owners) == identifier}
            if (observed_graph_surfaces != set(protected_graph_row["surfaces"])
                    or owned_paths[identifier] != set(protected_graph_spec.owned_paths)):
                raise ValueError("PACKAGE_MIGRATION_PROTECTED_GRAPH_SURFACE_REVIEW_REQUIRED")
            continue
        evidence = [
            {"path": path, "sha256": files[path]}
            for path in sorted(owned_paths[identifier])
        ]
        # Admission reviews every installed semantic kind except deliberately
        # generic OBJECT.  Seed the complete question denominator here; a
        # missing original-kind question must not disappear merely because
        # early migrations focused on the additive consequence kinds.
        for kind in registry:
            if kind == "OBJECT":
                continue
            row["classification"][kind] = {
                "status": "UNRESOLVED",
                "reason": "Migration retains this applicability question. Static ownership alone cannot refute a "
                + kind
                + " role.",
                "evidence": [],
            }
        spec = semantic_specs_by_id.get(identifier)
        # Every original non-OBJECT primary is an explicit row declaration,
        # including the 25 retained Tier-0 objects as well as source-owned
        # semantic objects.  Added extension kinds remain owned by their
        # dedicated review catalogs, so a primary label cannot bypass their
        # independent applicability and declaration checks.
        if _is_original_primary_kind(registry, row["kind"]):
            row["classification"][row["kind"]] = {
                "status": "APPLIES",
                "reason": _primary_original_kind_reason(
                    row["kind"], row["reason"]
                ),
                "evidence": deepcopy(evidence),
            }
        if spec is not None:
            for decision in spec.root_role_decisions:
                row["classification"][decision.kind] = {
                    "status": decision.status,
                    "reason": decision.reason,
                    "evidence": deepcopy(evidence),
                }
        candidates = {
            hint
            for surface in observed["surfaces"]
            if surface["path"] in owned_paths[identifier]
            for hint in surface["hints"]
        } | {row["kind"], *row["specializations"]}
        for obligation in namespace_contracts.requirements_for(registry, candidates):
            row["obligations"][obligation["id"]] = {
                "reason": "",
                "evidence": [],
                "declaration": {
                    field: "" for field in obligation["declaration_fields"]
                },
            }
        reviewed = reviewed_declarations(identifier)
        if reviewed:
            # These declarations bind only the obligations they literally
            # name.  Classification is owned by the explicit review catalogs;
            # deriving LEDGER refutation from the absence of a LEDGER
            # declaration would manufacture a set-complement decision.
            row["obligations"].update(
                {
                    name: {
                        "reason": "The owned implementation requires this explicit boundary; the declaration does not claim execution correctness.",
                        "evidence": deepcopy(evidence),
                        "declaration": answers,
                    }
                    for name, answers in reviewed.items()
                }
            )
        if identifier in previous:
            semantic_named_takeover = (
                identifier in semantic_specs_by_id and identifier in named_ids
            )
            named_metadata_transition = (
                identifier in selected_named_metadata_transitions
            )
            # Reviewed classifications and obligation evidence are retained
            # below, but the catalog-owned object rationale is generated source.
            # An explicit reviewed refresh must carry a changed necessity or
            # consequence boundary into objects.vstd; otherwise automatic
            # remigration can claim CURRENT while preserving stale semantics.
            if (
                not semantic_named_takeover
                and not named_metadata_transition
                and not (
                refresh_reviewed and identifier in semantic_specs_by_id
                )
            ):
                row["reason"] = deepcopy(previous[identifier]["reason"])
            if (
                refresh_reviewed
                and spec is not None
            ):
                # The exact current catalog owns the baseline. Keep an older
                # extra role only when its prior row carries an evidenced APPLIES
                # decision and the complete obligation-key denominator.
                row["specializations"] = _reviewed_semantic_specializations(
                    row, previous[identifier], registry
                )
            elif semantic_named_takeover:
                # This is the same object, not a new row. Accumulate the exact
                # catalog roles while retaining any separately reviewed role
                # already attached to the stable ID.
                row["specializations"] = sorted(
                    set(row["specializations"])
                    | set(previous[identifier]["specializations"])
                )
            else:
                row["specializations"] = deepcopy(
                    previous[identifier]["specializations"]
                )
            if refresh_reviewed:
                # A primary kind is already necessary by declaration; retaining
                # it again as a specialization creates a false self-refinement.
                # Explicit review refresh may retire only that redundant label,
                # while preserving every genuinely additional accumulated role.
                row["specializations"] = [
                    kind for kind in row["specializations"] if kind != row["kind"]
                ]
            if (
                current_representations
                and not semantic_named_takeover
                and not named_metadata_transition
            ):
                # Current payloads are selected evidence, not regenerable role
                # templates. A coverage refresh must not silently roll them back.
                row["payload"] = deepcopy(previous[identifier]["payload"])
            # Keep every old decision and binding byte-for-byte while adding
            # unanswered questions from the expanded registry. Replacing these
            # maps would silently omit the newly necessary applicability review.
            refreshed = dict(package_review_refresh.get(identifier, {}))
            if refresh_reviewed and reviewed:
                refreshed["classification"] = frozenset(
                    set(refreshed.get("classification", ()))
                    | {"LEDGER", "TRANSACTION"}
                )
                refreshed["obligations"] = frozenset(
                    set(refreshed.get("obligations", ())) | set(reviewed)
                )
            _merge_previous_binding_maps(
                row, previous[identifier], refreshed
            )
            if refresh_unresolved:
                # Refresh only unanswered questions, never APPLIES/refutation
                # evidence or a nonempty declaration. These remain review gates.
                for decision in row["classification"].values():
                    if decision["status"] == "UNRESOLVED":
                        decision["evidence"] = refresh_references(decision["evidence"])
                for obligation in row["obligations"].values():
                    if not obligation["reason"] and not any(
                        obligation["declaration"].values()
                    ):
                        obligation["evidence"] = refresh_references(
                            obligation["evidence"]
                        )
    # Authenticate the compiler marker and authored declarations before the
    # ordinary local-review projection replaces the marker with its open cell.
    if select_package_namespace_review and retain_harness:
        rows["vstd-harness"] = _retained_harness_namespace_review_input(
            root, rows["vstd-harness"], observed, registry,
        )
    _prepare_local_reviews_without_compiled_consequences(rows, previous)
    if select_source_refresh_binding:
        source_coordinate, _ = source_refresh_coordinate(root)
        rows[by_kind["GRAPH"]]["payload"]["source_refresh_coordinate"] = (
            source_coordinate
        )
    _rehome_unresolved_candidate_evidence(
        rows,
        previous,
        observed,
        {path: _owner_for_path(path, by_kind, semantic_owners) for path in files},
    )
    if select_package_namespace_review:
        # Apply every source-partitioned original-kind review, not only the
        # retained rows.  Each catalog remains fail-closed for undecided cells;
        # this step can migrate established decisions but cannot turn an
        # unresolved classification into an exemption.
        # The strict policy calls each review exactly as it always has; only the
        # recording policy passes the extra keyword.
        recording = {"record_gaps": True} if record_review_gaps else {}
        original_kind_recording = (
            {
                "record_gaps": True,
                "documented_retention_keys": _documented_applies_keys(root),
            }
            if record_review_gaps
            else {}
        )
        rows = package_original_kind_catalog.apply_partial_profiles(
            root, rows, files, **original_kind_recording
        )
        if reviewed_classifications is not None:
            # Only literal decisions owned by a validated catalog qualify. Rows
            # carried through that catalog cannot borrow its review authority.
            for profile in package_original_kind_catalog.partial_profiles():
                marker = f"Audited original-kind profile {profile.profile_id} revision {profile.revision} ({profile.canonical_digest}) "
                for assignment in profile.assignments:
                    owner = assignment.object_id
                    for item in assignment.decisions:
                        cell = rows[owner]["classification"].get(item.kind)
                        if cell and cell["status"] == item.status and cell["reason"].startswith(marker):
                            _remember_reviewed_classification(reviewed_classifications, owner, item.kind, cell, profile.profile_id)
        rows = package_namespace_review.apply_package_namespace_review(
            root, rows, files, **recording
        )
        if refresh_reviewed and record_review_gaps:
            ledger_authority = _reviewed_ledger_authority_rollover(root, previous, rows, files)
            if ledger_authority is not None:
                rows[_LEDGER_HISTORY_OWNER]["obligations"][_LEDGER_HISTORY_FAMILY] = ledger_authority
        rows = _review_stage(
            "records",
            package_semantic_review_records.apply_package_semantic_review_records,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "operations",
            package_semantic_review_operations.apply_package_semantic_review_operations,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "subjects",
            package_semantic_review_subjects.apply_package_semantic_review_subjects,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "verifier",
            package_semantic_review_verifier.apply_package_semantic_review_verifier,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "scripts",
            package_semantic_review_scripts.apply_package_semantic_review_scripts,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "admission",
            package_semantic_review_admission.apply_package_semantic_review_admission,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "commands",
            package_semantic_review_commands.apply_package_semantic_review_commands,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "hardware_cli",
            package_semantic_review_hardware_cli.apply_package_semantic_review_hardware_cli,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "partitions",
            package_semantic_review_partitions.apply_package_semantic_review_partitions,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "polish",
            package_semantic_review_polish.apply_package_semantic_review_polish,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "self_polish",
            package_semantic_review_self_polish.apply_package_semantic_review_self_polish,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "people",
            package_original_review_people.apply_package_original_review_people,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        if protected_graph_row is not None:
            rows["vstd-package-graph"] = _protected_graph_systems_review_input(
                root, rows["vstd-package-graph"], observed, registry,
            )
        rows = _review_stage(
            "systems",
            package_original_review_systems.apply_package_original_review_systems,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
        )
        rows = _review_stage(
            "computation",
            package_original_review_computation.apply_package_original_review_computation,
            root,
            rows,
            files,
            record_review_gaps,
            review_gaps,
            **({"record_gaps": True, "gaps": review_gaps} if record_review_gaps else {}),
        )
        def _parent_reviews() -> None:
            nonlocal rows
            for name, apply, reviewed in (
                (
                    "core",
                    package_semantic_review_core.apply_package_semantic_review_core,
                    {
                        package_semantic_review_core.CORE_OBJECT_ID: (
                            package_semantic_review_core.CORE_PATHS
                        )
                    },
                ),
                (
                    "package_object",
                    package_semantic_review_package_object.apply_package_semantic_review_package_object,
                    {
                        package_semantic_review_package_object.PACKAGE_OBJECT_ID: (
                            package_semantic_review_package_object.PACKAGE_OBJECT_PATHS
                        )
                    },
                ),
            ):
                rows = _review_stage(
                    name,
                    apply,
                    root,
                    rows,
                    files,
                    record_review_gaps,
                    review_gaps,
                    reviewed=reviewed,
                )

        if package_review_refresh:
            # The explicit refresh has already retired the old catalog-owned
            # answers. Review the two broad parents on their current, reduced
            # ownership before deciding whether any historical child transfer
            # still needs retirement. This makes the current parent reviews
            # independent instead of mistaking rehomed candidate evidence for
            # an idempotent historical transfer.
            _parent_reviews()
            _retire_transferred_reviews(rows, files, registry)
        else:
            _retire_transferred_reviews(rows, files, registry)
            _parent_reviews()
        if package_review_refresh:
            for object_id in package_review_refresh:
                prior = previous.get(object_id)
                if prior is None:
                    continue
                _require_reviewed_answers_survive(
                    object_id,
                    prior,
                    rows[object_id],
                    record=record_review_gaps,
                    gaps=review_gaps,
                )
        # Generated-predecessor obligations for kinds both reviews refute are
        # regenerated by no declaration stage; reasons.vstd keeps their
        # REQUIRED obligations unchanged, so restore any the stages dropped.
        for object_id, prior_row in previous.items():
            current_row = rows.get(object_id)
            if current_row is None:
                continue
            for key, value in prior_row.get("obligations", {}).items():
                if key in current_row["obligations"] or type(value) is not dict:
                    continue
                kind = key.split("-", 1)[0]
                prior_decision = prior_row["classification"].get(kind)
                current_decision = current_row["classification"].get(kind)
                declaration = value.get("declaration")
                reason = value.get("reason")
                if (
                    type(prior_decision) is dict
                    and prior_decision.get("status") == "DOES_NOT_APPLY"
                    and type(current_decision) is dict
                    and current_decision.get("status") == "DOES_NOT_APPLY"
                    and type(reason) is str
                    and reason.startswith("reasons.vstd:")
                    and reason.endswith("; fulfillment NOT_ESTABLISHED.")
                    and type(declaration) is dict
                    and bool(declaration)
                    and all(item == "NOT_ESTABLISHED" for item in declaration.values())
                ):
                    current_row["obligations"][key] = deepcopy(value)
    if select_harness_financial_classification:
        _select_harness_financial_classification(
            root,
            rows[by_kind["HARNESS"]],
            files,
            refresh_reviewed=refresh_reviewed,
        )
    _refresh_harness_launch_denominator(
        root,
        rows[by_kind["HARNESS"]],
        previous.get(by_kind["HARNESS"]),
        select_profile=select_harness_launch_profile,
        refresh_reviewed=refresh_reviewed,
        advance_reviewed=advance_harness_launch_profile,
    )
    reopened_obligations: dict[str, set[str]] = {}
    reopened_gaps = []
    if reopen_source_deltas:
        reopened_gaps = _reopen_rows(rows, reopen_source_deltas, previous)
        if record_review_gaps and select_package_namespace_review and select_source_semantic_profile:
            _readopt_reviewed_primaries(root, rows, previous, files, reopened_gaps)
        if retain_harness and protected_harness_row is not None:
            _readopt_reviewed_harness_sources(root, rows, files, reopened_gaps, protected_harness_row)
    if record_review_gaps and select_package_namespace_review and select_source_semantic_profile:
        package_semantic_review_operations.readopt_finite_issuance_roles(root, rows, files, reopened_gaps)
        _readopt_ledger_and_coordinator_roles(root, rows, files, reopened_gaps)
        _review_coordinator_receipt_and_verifier(root, rows, files, reviewed_classifications)
        _readopt_core_graph_source(root, rows, previous, files, reopened_gaps, reviewed_classifications)
        _readopt_core_agent_rechecked_successor(root, rows, previous, files, reopened_gaps,
                                                reviewed_classifications)
        _readopt_package_object_retention(root, rows, previous, files, reopened_gaps, reviewed_classifications)
        _readopt_package_object_retention(root, rows, previous, files, reopened_gaps, reviewed_classifications,
                                         owner="vstd-simulation")
        _readopt_package_object_retention(root, rows, previous, files, reopened_gaps, reviewed_classifications,
                                         owner=_MODEL_HARDWARE_BACKEND_OWNER)
        _readopt_model_hardware_backend_review(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_controller_source_roles(root, rows, previous, files, reopened_gaps, reviewed_classifications)
        _readopt_semantic_review_policy_primary(root, rows, previous, files, reopened_gaps, reviewed_classifications)
        _readopt_sim_measurement_sources(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_dispatch_cells(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_graph_contract_verifier(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_worker_runtime_verifier(root, rows, previous, files, reopened_gaps, reviewed_classifications)
        _readopt_polish_controller_runtime_receipt(root, rows, previous, files, reopened_gaps, reviewed_classifications)
        _readopt_windows_runtime_primaries(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_test_and_materializer_classifications(root, rows, previous, files, reopened_gaps, reviewed_classifications)
        _readopt_manifest_write_source(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_self_polish_source_roles(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_partition_denial_rebindings(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_polish_findings_projection(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_source_successor_family_reviews(root, previous, rows, files, reopened_gaps,
                                                 reviewed_classifications)
        _readopt_accelerator_sensor_successor(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_polish4_partition_declarations(root, previous, rows, files, reopened_gaps,
                                                reviewed_classifications)
        _readopt_polish4_policy_declarations(root, previous, rows, files, reopened_gaps)
        _readopt_line_cited_source_successors(root, previous, rows, files, reopened_gaps, reviewed_classifications)
        _readopt_model_hardware_linux_declarations(root, previous, rows, files, reopened_gaps)
    if reopened_gaps:
        for gap in reopened_gaps:
            reopened_obligations.setdefault(gap["object_id"], set()).update(
                gap["obligations"]
            )
        if review_gaps is not None:
            review_gaps.extend(reopened_gaps)
    # Membership is final here, so ordinary refresh keeps the root's derived commitments
    # consistent with it.  An explicit retirement instead validates the commitments the
    # maintainer enriched and refuses a wrong one; it never repairs them.
    if not retire_package_graph_instance_check:
        _refresh_package_graph_dependency_commitments(
            rows, registry, by_kind["GRAPH"]
        )
    namespace = {
        "schema_version": namespace_manifest.SCHEMA,
        "extensions": [],
        "registry_digest": namespace_contracts.registry_document(registry)["digest"],
        "objects": list(rows.values()),
    }
    if "consequence_graph" in document.get("namespace", {}):
        # Migration does not rediscover effects or authorize replacing selected
        # evidence. Even stale bindings must survive for an explicit review.
        namespace["consequence_graph"] = deepcopy(
            document["namespace"]["consequence_graph"]
        )
    if "instance_checks" in document.get("namespace", {}):
        namespace["instance_checks"] = deepcopy(
            document["namespace"]["instance_checks"]
        )
        if replace_structural_instance_checks:
            if document.get("schema_version") not in package_manifest.SCHEMAS:
                raise ValueError(
                    "PACKAGE_MIGRATION_STRUCTURAL_REPLACEMENT_REQUIRES_ADDITIVE_PACKAGE"
                )
            _replace_structural_instance_checks(namespace, registry)
    if "execution_checks" in document.get("namespace", {}):
        namespace["execution_checks"] = deepcopy(
            document["namespace"]["execution_checks"]
        )
        if semantic_active:
            _rehome_execution_checks(namespace, rows, semantic_owners)
            if refresh_reviewed:
                _refresh_reviewed_ledger_execution(root, namespace, rows, files)
                _select_reviewed_coordinator_authority(root, namespace, rows, files)
                _select_retained_typed_requests(root, namespace, rows, files)
                _select_commissioned_fixture_recovery(root, namespace, rows, files)
    if select_manifest_publication:
        from verifier.runtime import manifest_write_execution

        path = manifest_write_execution.IMPLEMENTATION
        installed = Path(manifest_write_execution.__file__).with_name(
            "namespace_cli.py"
        )
        if files.get(path) != bytes_digest(installed.read_bytes()):
            raise ValueError("PACKAGE_MIGRATION_PUBLICATION_IMPLEMENTATION_DIFFERS")
        selection = {
            "object_id": "vstd-manifest-write",
            "mechanism": manifest_write_execution.ADAPTER,
            "reason": "This object owns the installed manifest template and formatter handlers. Fresh private-file executions test their preconditions, publication failures and retry boundaries without touching operator manifests.",
            "evidence": [{"path": path, "sha256": files[path]}],
        }
        checks = namespace.setdefault("execution_checks", [])
        _upsert_execution_check(
            checks, selection, refresh_reviewed=refresh_reviewed
        )
    if select_worker_protocol:
        from verifier.runtime import worker_protocol_execution

        _select_worker_protocol(
            root,
            namespace,
            _execution_owner_row(
                rows,
                semantic_owners,
                semantic_active=semantic_active,
                mechanism=worker_protocol_execution.ADAPTER,
                fallback_owner=by_kind["VERIFIER"],
            ),
            files,
            refresh_reviewed=refresh_reviewed,
        )
    if select_provenance_policy:
        from verifier.runtime import provenance_policy_execution

        _select_provenance_policy(
            root,
            namespace,
            _execution_owner_row(
                rows,
                semantic_owners,
                semantic_active=semantic_active,
                mechanism=provenance_policy_execution.ADAPTER,
                fallback_owner=by_kind["OBJECT"],
            ),
            files,
            refresh_reviewed=refresh_reviewed,
        )
    if select_resource_measurement:
        _select_resource_measurement(
            root,
            namespace,
            rows[by_kind["SIM"]],
            files,
            refresh_reviewed=refresh_reviewed,
        )
    if select_token_asset:
        from verifier.runtime import token_asset_execution

        _select_token_asset(
            root,
            namespace,
            _execution_owner_row(
                rows,
                semantic_owners,
                semantic_active=semantic_active,
                mechanism=token_asset_execution.ADAPTER,
                fallback_owner=next(
                    identifier for identifier, row in rows.items()
                    if row.get("object_id") == "vstd-token"
                ),
            ),
            files,
            refresh_reviewed=refresh_reviewed,
        )
    if select_emulator_control:
        from verifier.runtime import emulator_control_execution

        _select_emulator_control(
            root,
            namespace,
            _execution_owner_row(
                rows,
                semantic_owners,
                semantic_active=semantic_active,
                mechanism=emulator_control_execution.ADAPTER,
                fallback_owner=next(
                    identifier for identifier, row in rows.items()
                    if row.get("object_id")
                    == "vstd-firmware-emulator-accounting"
                ),
            ),
            files,
            refresh_reviewed=refresh_reviewed,
        )
    if select_compiled_consequence_graph:
        if not refresh_reviewed:
            raise ValueError(
                "PACKAGE_MIGRATION_CONSEQUENCE_GRAPH_REQUIRES_REVIEW_REFRESH"
            )
        prior_graph = document.get("namespace", {}).get("consequence_graph")
        if prior_graph is not None and not (
            namespace_consequences.is_compiled_effect_graph(
                prior_graph, document["namespace"]["objects"]
            )
            or namespace_consequences.is_pre_reviewed_control_compiled_effect_graph(
                prior_graph, document["namespace"]["objects"]
            )
            or namespace_consequences.is_legacy_compiled_effect_graph(
                prior_graph, document["namespace"]["objects"]
            )
        ):
            raise ValueError(
                "PACKAGE_MIGRATION_CONSEQUENCE_GRAPH_SELECTION_CONFLICT"
            )
        namespace["consequence_graph"] = (
            namespace_consequences.compile_reviewed_effect_graph(
                list(rows.values()), registry, observed
            )
        )
    # Consequence retention is a compiler invariant of the fully selected
    # graph, not an opt-in local source-review family.  Run it only after
    # selected execution adapters have installed their final roles and checks;
    # deriving earlier can miss consequences those selections add.  Admission
    # uses EMPTY when no explicit consequence_graph is stored because typed
    # operand edges still imply roles; migration must use the same denominator.
    consequence_graph = namespace.get(
        "consequence_graph", namespace_consequences.EMPTY
    )
    derived_consequences = namespace_consequences.derive_consequences(
        list(rows.values()),
        registry,
        observed,
        consequence_graph,
    )
    _apply_required_consequence_kinds(
        rows,
        previous,
        observed,
        registry,
        derived_consequences["required_kinds"],
        reviewed_classifications=reviewed_classifications,
        reopened_obligations=reopened_obligations,
    )
    # Direct ``migrate`` callers may supply an in-memory predecessor without an
    # installed root file.  A documented-reason compilation is valid only when
    # the selector can bind the sole ledger to the exact co-located registry;
    # ordinary root refresh always has that file.
    reason_selection = None
    if (root / "objects.vstd").is_file():
        reason_selection = _apply_documented_obligation_bindings(root, rows, observed, registry)
    _mc_owner = "vstd-package-manifest-migration-controller"
    _mc_row = rows.get(_mc_owner)
    if type(_mc_row) is dict and type(_mc_row.get("obligations")) is dict:
        _blanked = dict(rows)
        for _owner in package_semantic_review_partitions.PARTITION_OBJECT_IDS:
            _row = rows.get(_owner)
            if type(_row) is dict and type(_row.get("obligations")) is dict:
                _blanked[_owner] = {
                    **_row,
                    "classification": {},
                    "obligations": {
                        _name: _value
                        for _name, _value in _row["obligations"].items()
                        if _name.split("-", 1)[0]
                        not in package_semantic_review_partitions.REVIEW_KINDS
                    },
                }
        _replayed = package_semantic_review_partitions.apply_package_semantic_review_partitions(
            root, _blanked, files)
        for _name, _binding in _replayed[_mc_owner]["obligations"].items():
            if _name.split("-", 1)[0] in package_semantic_review_partitions.REVIEW_KINDS:
                _mc_row["obligations"][_name] = _binding
    from verifier.runtime import package_original_kind_catalog_experiments_hardware as experiment_catalog

    experiment_cells = experiment_catalog.select_experiment_catalog_documentary_contribution(
        root, rows, previous, files, consequence_graph, reason_selection,
        requested=select_experiment_catalog_documentary,
        current_source_profile=select_package_namespace_review and select_source_semantic_profile,
    )
    if experiment_cells:
        rows[experiment_catalog._EXPERIMENT_CATALOG_OWNER]["classification"].update(experiment_cells)
    fixture_actor_enrolled = package_original_kind_catalog.fixture_ledger_actor_selected(previous)
    if select_fixture_ledger_actor_review or fixture_actor_enrolled:
        if not (select_package_namespace_review and select_source_semantic_profile):
            raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_REVIEW_AND_SOURCE_PROFILE_REQUIRED")
        compiled_actor = package_original_kind_catalog.compile_fixture_ledger_actor(
            root, rows, files, consequence_graph, reason_selection=reason_selection,
        )
        if fixture_actor_enrolled:
            package_original_kind_catalog.require_current_fixture_ledger_actor(previous, compiled_actor)
        rows[package_original_kind_catalog._FIXTURE_LEDGER_OWNER]["classification"][
            package_original_kind_catalog._FIXTURE_LEDGER_KIND
        ] = compiled_actor
    _apply_explanation_schema_actor_review(
        root, rows, previous, files, consequence_graph, reason_selection,
        requested=select_explanation_schema_actor_review,
        current_source_profile=select_package_namespace_review and select_source_semantic_profile,
    )
    _apply_component_index_schema_actor_review(
        root, rows, previous, files, consequence_graph, reason_selection,
        requested=select_component_index_schema_actor_review,
        current_source_profile=select_package_namespace_review and select_source_semantic_profile,
    )
    _apply_metadata_schema_reviews(
        root, rows, previous, files, consequence_graph, reason_selection,
        requested=select_metadata_schema_reviews,
        selection_namespace=namespace,
        current_source_profile=select_package_namespace_review and select_source_semantic_profile,
    )
    if record_review_gaps and select_package_namespace_review and select_source_semantic_profile:
        _readopt_partition_facet_declarations(root, previous, rows, files, owners=_DOCUMENT_FACET_SOURCE_REVIEWS)
    _apply_registered_document_policy_denials(
        root, rows, previous, files, consequence_graph, reason_selection,
        requests=select_registered_document_policy_denials,
        legacy=(select_document_policy_denials, select_event_graph_document_policy_denials,
                select_actor_hyper_document_policy_denials),
        current_source_profile=select_package_namespace_review and select_source_semantic_profile,
        selection_namespace=namespace,
        **({"reviewed_classifications": reviewed_classifications} if reviewed_classifications is not None else {}),
    )
    _apply_closed_python_original_kind_denials(
        root, rows, previous, files, consequence_graph, reason_selection,
        current_source_profile=select_package_namespace_review and select_source_semantic_profile,
        reviewed_classifications=reviewed_classifications,
    )
    if record_review_gaps and select_package_namespace_review and select_source_semantic_profile:
        _readopt_partition_facet_declarations(root, previous, rows, files)
        _readopt_reviewed_primary_declarations(root, previous, rows, files)
        _readopt_materializer_facet_declarations(root, previous, rows, files)
        for owner, authored in _published_partition_declarations(root, previous, rows, files).items():
            rows[owner]["obligations"].update(authored)
        _readopt_portable_reader_commands(root, previous, rows, files, reopened_gaps, reviewed_classifications)
    _compact_compiled_classification_reasons(rows)
    _retain_checked_documentary_required_bindings(
        root, namespace, document.get("representation_updates", ()),
        previous, reason_selection, observed, registry,
    )
    if select_source_semantic_profile:
        # Bind the final reviewed and compiled answers before their graph
        # representation digest is refreshed below.
        prior_graph = previous.get(by_kind["GRAPH"], {})
        prior_profile = prior_graph.get("payload", {}).get("source_semantic_profile")
        if type(prior_profile) is dict and prior_profile.get("schema_version") == pending_carry.SCHEMA:
            pending_carry.require_transition(prior_profile, prior_profile, list(previous.values()), list(rows.values()))
            selected_profile = deepcopy(prior_profile)
        else:
            selected_profile = source_semantic_profile(root, rows)
        rows[by_kind["GRAPH"]]["payload"]["source_semantic_profile"] = selected_profile
    result = {
        **retained,
        "schema_version": package_manifest.SCHEMA,
        "namespace": namespace,
    }
    if current_representations:
        result.update(
            schema_version=(
                package_manifest.PACKAGE_REPRESENTATION_SCHEMA
                if document.get("schema_version")
                == package_manifest.PACKAGE_REPRESENTATION_SCHEMA
                else package_manifest.REPRESENTATION_SCHEMA
            ),
            representation_updates=(
                _refreshed_representation_updates(
                    document,
                    retained,
                    rows,
                    registry,
                    files,
                    select_harness_launch_profile=select_harness_launch_profile,
                )
                if document.get("representation_updates")
                else []
            ),
        )
    if protected_harness_row is not None:
        if retain_harness:
            _retained_harness_compiler_row(result, protected_harness_spec, files)
        else:
            _require_protected_harness_compiler_preservation(document, result, files, protected_harness_spec)
    if protected_graph_row is not None:
        _require_protected_graph_compiler_preservation(
            document, result, files, protected_graph_spec,
            refresh_root=root if select_source_refresh_binding else None,
            source_review_deltas=(
                reopen_source_deltas
                if record_review_gaps and select_source_semantic_profile and select_package_namespace_review
                else None
            ),
        )
    if retire_package_graph_instance_check:
        if document.get("schema_version") not in package_manifest.SCHEMAS:
            raise ValueError(
                "PACKAGE_MIGRATION_PACKAGE_GRAPH_RETIREMENT_REQUIRES_ADDITIVE_PACKAGE"
            )
        _retire_package_graph_instance_check(
            namespace,
            registry,
            by_kind["GRAPH"],
            result.get("representation_updates", []),
            files,
        )
    encoded_size = len(canonical_bytes(result)) + 1
    try:
        structure_nodes = namespace_manifest.structure_node_count(
            result,
            limit=namespace_manifest.MAX_PACKAGE_NAMESPACE_NODES,
        )
    except ValueError as exc:
        if str(exc) == "NAMESPACE_MANIFEST_STRUCTURE_CAPACITY":
            raise ValueError(
                "PACKAGE_MIGRATION_MANIFEST_STRUCTURE_CAPACITY_EXHAUSTED"
            ) from exc
        raise
    if (
        encoded_size > tier_zero_manifest.MAX_EXTENDED_MANIFEST_BYTES
        or structure_nodes > namespace_manifest.MAX_NAMESPACE_NODES
    ):
        # Version 5 changes only the bounded transport profile.  It retains the
        # v4 representation contract and never authorizes dropping declarations
        # merely to make a complete package graph fit an older byte ceiling.
        result["schema_version"] = package_manifest.PACKAGE_REPRESENTATION_SCHEMA
        result.setdefault("representation_updates", [])
        encoded_size = len(canonical_bytes(result)) + 1
        try:
            namespace_manifest.structure_node_count(
                result,
                limit=namespace_manifest.MAX_PACKAGE_NAMESPACE_NODES,
            )
        except ValueError as exc:
            if str(exc) == "NAMESPACE_MANIFEST_STRUCTURE_CAPACITY":
                raise ValueError(
                    "PACKAGE_MIGRATION_MANIFEST_STRUCTURE_CAPACITY_EXHAUSTED"
                ) from exc
            raise
    inline_encoded_size = encoded_size
    if (
        encoded_size > tier_zero_manifest.MAX_PACKAGE_MANIFEST_BYTES
        or result["schema_version"]
        == package_manifest.PACKAGE_REPRESENTATION_SCHEMA
        and encoded_size > _COMPACT_TRANSPORT_PREFERRED_BYTES
    ):
        # Version 6 changes only how repeated evidence arrays are transported.
        # The encoder first validates the complete inline namespace and then
        # proves that normalizing its digest selectors reproduces those exact
        # semantics.  This is therefore a bounded representation change, not
        # authority to omit a decision, reason, declaration, or evidence item.
        compact_result = deepcopy(result)
        try:
            compact_result["namespace"] = namespace_manifest.compact_manifest(
                compact_result["namespace"]
            )
        except ValueError as exc:
            if str(exc) in {
                "NAMESPACE_MANIFEST_STRUCTURE_CAPACITY",
                "NAMESPACE_COMPACT_EXPANDED_STRUCTURE_CAPACITY",
            }:
                raise ValueError(
                    "PACKAGE_MIGRATION_MANIFEST_STRUCTURE_CAPACITY_EXHAUSTED"
                ) from exc
            if str(exc) == "NAMESPACE_COMPACT_EXPANDED_BYTE_CAPACITY":
                raise ValueError(
                    "PACKAGE_MIGRATION_MANIFEST_CAPACITY_EXHAUSTED"
                ) from exc
            raise
        compact_result["schema_version"] = (
            package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
        )
        compact_result.setdefault("representation_updates", [])
        compact_encoded_size = len(canonical_bytes(compact_result)) + 1
        if (
            compact_encoded_size < inline_encoded_size
            or inline_encoded_size
            > tier_zero_manifest.MAX_PACKAGE_MANIFEST_BYTES
        ):
            result = compact_result
            encoded_size = compact_encoded_size
            try:
                namespace_manifest.structure_node_count(
                    result,
                    limit=namespace_manifest.MAX_PACKAGE_NAMESPACE_NODES,
                )
            except ValueError as exc:
                if str(exc) == "NAMESPACE_MANIFEST_STRUCTURE_CAPACITY":
                    raise ValueError(
                        "PACKAGE_MIGRATION_MANIFEST_STRUCTURE_CAPACITY_EXHAUSTED"
                    ) from exc
                raise
    if encoded_size > tier_zero_manifest.MAX_PACKAGE_MANIFEST_BYTES:
        raise ValueError("PACKAGE_MIGRATION_MANIFEST_CAPACITY_EXHAUSTED")
    package_manifest.select(
        result, repository=coordinate["remote"], revision=coordinate["revision"]
    )
    return result


def selected_refresh_options(document: dict) -> dict[str, bool]:
    """Recover only migration choices already selected by ``document``.

    Automatic refresh is deliberately narrower than the maintainer command: it
    may update current source bindings and extend an already installed review
    catalog, but it must not opt a repository into a new execution mechanism or
    semantic review policy merely because a newer Verifier knows about one.
    """

    document = expand_compact_document(document)
    namespace = document.get("namespace", {})
    rows = namespace.get("objects", [])
    mechanisms = {
        row.get("mechanism")
        for row in namespace.get("execution_checks", [])
        if type(row) is dict
    }
    semantic_specs_by_id = {
        spec.object_id: spec
        for spec in package_semantic_ownership.SEMANTIC_OWNERSHIP_SPECS
    }
    installed_semantic_ids = _installed_semantic_catalog_ids(
        rows, semantic_specs_by_id, namespace_document=document
    )
    installed_review_ids = _installed_package_review_ids(rows)
    harness = next(
        (
            row
            for row in rows
            if type(row) is dict and row.get("object_id") == "vstd-harness"
        ),
        {},
    )
    harness_classification = harness.get("classification", {})
    financial_selected = any(
        type(harness_classification.get(kind)) is dict
        and harness_classification[kind].get("status") != "UNRESOLVED"
        for kind in ("LEDGER", "TRANSACTION")
    )
    harness_payload = harness.get("payload", {})
    launch_profile_selected = (
        type(harness_payload) is dict
        and "direct_launch_denominator" in harness_payload
    )
    graph = next(
        (
            row
            for row in rows
            if type(row) is dict and row.get("object_id") == "vstd-package-graph"
        ),
        {},
    )
    source_refresh_selected = (
        type(graph.get("payload")) is dict
        and "source_refresh_coordinate" in graph["payload"]
    )
    source_semantic_profile_selected = (
        type(graph.get("payload")) is dict
        and "source_semantic_profile" in graph["payload"]
    )
    valid_source_semantic_profile = False
    if source_semantic_profile_selected:
        try:
            raw_profile = graph["payload"]["source_semantic_profile"]
            if type(raw_profile) is dict and raw_profile.get("schema_version") == pending_carry.SCHEMA:
                raise ValueError("PACKAGE_MIGRATION_SOURCE_PROFILE_PENDING")
            validated_source_semantic_profile = pending_carry.baseline_profile(raw_profile)
        except (KeyError, TypeError, ValueError):
            pass
        else:
            valid_source_semantic_profile = _source_semantic_profile_matches_rows(
                validated_source_semantic_profile, rows
            )
    review_catalog_ids = set(_package_review_refresh_catalog())
    complete_review_lifecycle = (
        bool(review_catalog_ids)
        and installed_review_ids == review_catalog_ids
        and valid_source_semantic_profile
    )
    return {
        "select_manifest_publication": (
            "verifier-manifest-publication-1" in mechanisms
        ),
        "select_worker_protocol": "verifier-worker-protocol-1" in mechanisms,
        "select_provenance_policy": (
            "verifier-provenance-policy-1" in mechanisms
        ),
        "select_resource_measurement": (
            "verifier-resource-measurement-1" in mechanisms
        ),
        "select_token_asset": "verifier-token-asset-1" in mechanisms,
        "select_emulator_control": "verifier-emulated-control-1" in mechanisms,
        "select_harness_financial_classification": financial_selected,
        "select_harness_launch_profile": launch_profile_selected,
        "select_source_refresh_binding": source_refresh_selected,
        "select_source_semantic_profile": source_semantic_profile_selected,
        "select_package_namespace_review": complete_review_lifecycle,
        "select_compiled_consequence_graph": (
            namespace_consequences.is_compiled_effect_graph(
                namespace.get("consequence_graph"), rows
            )
            or namespace_consequences.is_pre_reviewed_control_compiled_effect_graph(
                namespace.get("consequence_graph"), rows
            )
            or namespace_consequences.is_legacy_compiled_effect_graph(
                namespace.get("consequence_graph"), rows
            )
        ),
        "install_semantic_ownership": bool(installed_semantic_ids),
        # Replacing a selected check changes evidence authority.  That remains
        # an explicit maintainer migration, never an automatic source refresh.
        "replace_structural_instance_checks": False,
        "retire_package_graph_instance_check": False,
    }


def expand_compact_document(document: dict) -> dict:
    """Return the inline version-5 form of a compact version-6 root.

    A compact namespace stores evidence-set pointers, while every reviewed-answer
    gate below reads the evidence arrays themselves. Expansion is the exact
    inverse of the compact transport (``normalize_manifest`` proves it), so the
    gates see the same semantics a version-5 root would show. Any other document
    is returned unchanged, and the stored document is never mutated.
    """

    if document.get("schema_version") != package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA:
        return document
    expanded = {key: value for key, value in document.items() if key != "namespace"}
    expanded = deepcopy(expanded)
    expanded["schema_version"] = package_manifest.PACKAGE_REPRESENTATION_SCHEMA
    expanded["namespace"] = namespace_manifest.normalize_manifest(document["namespace"])
    return expanded


def refresh_selected_manifest(
    root: Path,
    document: dict,
    *,
    record_review_gaps: bool = False,
    review_gaps: list[dict[str, Any]] | None = None,
    source_deltas: list[dict[str, Any]] | None = None,
    reviewed_classifications: dict | None = None,
) -> dict:
    """Regenerate current bindings without inventing new selected policies.

    With ``record_review_gaps`` every review stage records, rather than refuses, the
    gaps it meets and appends them to ``review_gaps``; unanswered questions stay
    unanswered.  ``source_deltas`` then names the reviewed answers whose source
    changed meaning, which are reopened instead of refusing the whole refresh.  The
    default is the maintainer's refusing policy.
    """

    document = expand_compact_document(document)
    rows = document["namespace"]["objects"]
    graph = next((row for row in rows if row.get("object_id") == "vstd-package-graph"), {})
    payload = graph.get("payload", {})
    if "source_semantic_profile" in payload:
        selected = payload["source_semantic_profile"]
        if type(selected) is not dict or selected.get("schema_version") not in (
            pending_carry.BASELINE_SCHEMA, pending_carry.SCHEMA,
        ):
            pending_carry.inspect_profile(selected, rows)
    options: dict[str, Any] = dict(selected_refresh_options(document))
    if options["select_source_semantic_profile"] and not (
        record_review_gaps and source_deltas is not None
    ):
        _validate_source_semantic_refresh(root, document)
    if record_review_gaps:
        if reviewed_classifications is not None:
            options["reviewed_classifications"] = reviewed_classifications
        options["record_review_gaps"] = True
        options["review_gaps"] = review_gaps
        options["reopen_source_deltas"] = source_deltas
        # A manifest that already carries reviewed package answers has opted into
        # the review lifecycle.  Recording gaps lets the catalogs extend it to
        # objects and kinds added since, instead of freezing it at the old shape.
        if _installed_package_review_ids(document["namespace"]["objects"]):
            options["select_package_namespace_review"] = True
    return migrate(
        root,
        document,
        refresh_unresolved=True,
        refresh_reviewed=True,
        **options,
    )


def _select_worker_protocol(
    root: Path,
    namespace: dict,
    row: dict,
    files: dict[str, str],
    *,
    refresh_reviewed: bool = False,
) -> None:
    """Opt into one reviewed role; never replace a prior decision or selection."""
    from verifier.runtime import worker_protocol_execution as execution

    path = execution.IMPLEMENTATION
    installed = Path(execution.__file__).with_name("package_execution.py")
    if (
        files.get(path) != bytes_digest(installed.read_bytes())
        or "file:" + path not in row["surfaces"]
    ):
        raise ValueError("PACKAGE_MIGRATION_PROTOCOL_IMPLEMENTATION_DIFFERS")
    evidence = [{"path": path, "sha256": files[path]}]
    reason = "The owned installed dispatcher implements a fixed local request/reply protocol; this does not authenticate the host or establish confinement."
    if row.get("object_id") == "vstd-package-worker-exchange":
        reviewed = _canonical_review_selection(
            root,
            row,
            files,
            package_semantic_review_operations,
            "PROTOCOL",
            "PACKAGE_MIGRATION_PROTOCOL",
            refresh_reviewed=refresh_reviewed,
        )
        selected = {
            "object_id": row["object_id"],
            "mechanism": execution.ADAPTER,
            "reason": reason,
            "evidence": evidence,
        }
        checks = namespace.setdefault("execution_checks", [])
        staged_checks = deepcopy(checks)
        _upsert_execution_check(
            staged_checks, selected, refresh_reviewed=refresh_reviewed
        )
        row["classification"]["PROTOCOL"] = reviewed["decision"]
        row["obligations"].update(reviewed["bindings"])
        checks[:] = staged_checks
        return
    decision = {"status": "APPLIES", "reason": reason, "evidence": evidence}
    previous = row["classification"]["PROTOCOL"]
    if _review_decision_conflicts(
        previous, decision, refresh_reviewed=refresh_reviewed
    ):
        raise ValueError("PACKAGE_MIGRATION_PROTOCOL_DECISION_CONFLICT")
    declarations = {
        "PROTOCOL-0.1-participants-and-states": {
            "participants": "Installed dispatcher and one selected fixed local worker process.",
            "roles": "Dispatcher captures source and request; worker returns observations; parent checks correspondence before route predicates.",
            "states": "Source capture, launch, reply parsing, request/source validation, return or refusal.",
            "transitions": "Only zero exit, bounded strict output, exact request and recaptured source pins permit return.",
        },
        "PROTOCOL-0.2-ordering-and-replay": {
            "message_authority": "Closed installed worker selection and host interpreter are trust assumptions; no external authentication claim.",
            "ordering": "One request and one captured terminal response per invocation; no multiplexed or distributed ordering claim.",
            "replay": "Fresh nonce plus exact object and collection commitments; failed launches do not automatically retry.",
            "compatibility": "Exact registered request and response versions; no implicit version negotiation.",
        },
        "PROTOCOL-0.3-failures-and-progress": {
            "failure_assumptions": "Trusted host interpreter, filesystem and subprocess transport; injected faults are finite controls, not arbitrary-host safety.",
            "safety": "Malformed, substituted, stale or oversized replies cannot supply a validated exchange.",
            "liveness": "Under a responsive host, the production dispatcher waits for the launched worker using the selected adapter's finite deadline (30 seconds by default, integer range 1 through 90 seconds). It polls exit, elapsed time and spooled output, then checks owned-process cleanup separately. Returned output prefixes are bounded to 1048576 standard-output bytes and 65536 standard-error bytes. Launch time, total wall time, disk consumption and eventual worker success are outside this bound.",
            "recovery": "Unavailable or undecodable evidence leaves domain evaluation UNKNOWN. A complete nonempty reply with invalid encoding or syntax from the selected stable worker fails reply-format conformance; a contradictory decoded binding fails domain evaluation. No refusal authorizes automatic retry.",
        },
    }
    selected = {
        "object_id": row["object_id"],
        "mechanism": execution.ADAPTER,
        "reason": reason,
        "evidence": evidence,
    }
    checks = namespace.setdefault("execution_checks", [])
    # The execution selection is part of the same reviewed transaction as the
    # role and declaration bindings.  Validate it before mutating the owner so
    # a conflicting prior selection cannot leave a half-selected PROTOCOL.
    staged_checks = deepcopy(checks)
    _upsert_execution_check(
        staged_checks, selected, refresh_reviewed=refresh_reviewed
    )
    for name, answers in declarations.items():
        binding = {"reason": reason, "evidence": evidence, "declaration": answers}
        previous = row["obligations"].get(name)
        if _review_binding_conflicts(
            previous, binding, refresh_reviewed=refresh_reviewed
        ):
            raise ValueError("PACKAGE_MIGRATION_PROTOCOL_DECLARATION_CONFLICT")
        row["obligations"][name] = binding
    row["classification"]["PROTOCOL"] = decision
    if row.get("kind") != "PROTOCOL" and "PROTOCOL" not in row["specializations"]:
        row["specializations"].append("PROTOCOL")
    checks[:] = staged_checks


def _select_provenance_policy(
    root: Path,
    namespace: dict,
    row: dict,
    files: dict[str, str],
    *,
    refresh_reviewed: bool = False,
) -> None:
    """Add a reviewed executable POLICY role, never an assumed authority grant."""
    from verifier.runtime import provenance_policy_execution as execution

    path = execution.IMPLEMENTATION
    installed = Path(execution.__file__).parents[1] / "data/policy.py"
    if (
        files.get(path) != bytes_digest(installed.read_bytes())
        or "file:" + path not in row["surfaces"]
    ):
        raise ValueError("PACKAGE_MIGRATION_POLICY_IMPLEMENTATION_DIFFERS")
    evidence = [{"path": path, "sha256": files[path]}]
    reason = "The owned installed provenance-policy engine decides recorded-lineage predicates; this is neither provenance truth nor license authority or downstream enforcement."
    if row.get("object_id") == "vstd-dataset-provenance-policy":
        reviewed = _canonical_review_selection(
            root,
            row,
            files,
            package_semantic_review_records,
            "POLICY",
            "PACKAGE_MIGRATION_POLICY",
            refresh_reviewed=refresh_reviewed,
        )
        selected = {
            "object_id": row["object_id"],
            "mechanism": execution.ADAPTER,
            "reason": reason,
            "evidence": evidence,
        }
        checks = namespace.setdefault("execution_checks", [])
        staged_checks = deepcopy(checks)
        _upsert_execution_check(
            staged_checks, selected, refresh_reviewed=refresh_reviewed
        )
        row["classification"]["POLICY"] = reviewed["decision"]
        row["obligations"].update(reviewed["bindings"])
        checks[:] = staged_checks
        return
    decision = {"status": "APPLIES", "reason": reason, "evidence": evidence}
    previous = row["classification"]["POLICY"]
    if _review_decision_conflicts(
        previous, decision, refresh_reviewed=refresh_reviewed
    ):
        raise ValueError("PACKAGE_MIGRATION_POLICY_DECISION_CONFLICT")
    declarations = {
        "POLICY-0.1-rules-and-precedence": {
            "scope": "Three distinct predicates over the selected target's recorded ancestor closure, including the target itself.",
            "decision_inputs": "ProvenanceHypergraph, target identifier, recorded statuses/rights and optional approved license identifiers.",
            "precedence": "Structural validity precedes decision. Grounded encoding is authoritative; solver/direct disagreements raise rather than choosing a preferred answer.",
            "defaults": "No-revoked differs from all-valid; missing target and rootless license evidence are indeterminate. Missing rights do not satisfy approval; explicit empty license selection stays empty.",
        },
        "POLICY-0.2-authority-and-exceptions": {
            "authority": "The caller selects the graph, predicate and license list; authenticity of metadata and legal authority are outside this implementation.",
            "exceptions": "No override argument bypasses structural or encoding checks; selecting a different predicate is a different named claim.",
            "revisions": "Installed source defines each rule. Explicit per-call license selections replace that call's default list; there is no persistent revision service.",
            "activation": "Each invocation reads its supplied graph and configuration; no cached approval or external enforcement activation is promised.",
        },
        "POLICY-0.3-enforcement-and-decisions": {
            "enforcement_points": "All three public verification methods validate structure and certify their emitted encoding before a determined result.",
            "decision_evidence": "Results carry policy/target identifiers, verdict, clauses and variable map. Encoding errors may retain a kernel-checkable certificate; normal result records do not export it.",
            "bypass_handling": "Malformed lineage and contradictory or incomplete encodings refuse; downstream callers remain responsible for enforcing these decisions.",
            "unavailable_behavior": "An absent target or rootless source-license question is INDETERMINATE, not successful compliance. Unsupported external truth is not inferred.",
        },
    }
    bindings = {
        name: {"reason": reason, "evidence": evidence, "declaration": answers}
        for name, answers in declarations.items()
    }
    for name, binding in bindings.items():
        previous = row["obligations"].get(name)
        if _review_binding_conflicts(
            previous, binding, refresh_reviewed=refresh_reviewed
        ):
            raise ValueError("PACKAGE_MIGRATION_POLICY_DECLARATION_CONFLICT")
    selected = {
        "object_id": row["object_id"],
        "mechanism": execution.ADAPTER,
        "reason": reason,
        "evidence": evidence,
    }
    checks = namespace.get("execution_checks", [])
    staged_checks = deepcopy(checks)
    _upsert_execution_check(
        staged_checks, selected, refresh_reviewed=refresh_reviewed
    )
    # Do not partially update the draft if any reviewed answer conflicts.
    row["classification"]["POLICY"] = decision
    row["obligations"].update(bindings)
    if row.get("kind") != "POLICY" and "POLICY" not in row["specializations"]:
        row["specializations"].append("POLICY")
    namespace.setdefault("execution_checks", [])[:] = staged_checks


def _select_resource_measurement(
    root: Path,
    namespace: dict,
    row: dict,
    files: dict[str, str],
    *,
    refresh_reviewed: bool = False,
) -> None:
    """Bind both actual meter roles, without assuming physical sensor accuracy."""
    from verifier.runtime import resource_measurement_execution as execution

    paths = [
        execution.IMPLEMENTATION,
        "src/verifier/domains/contracts/sim_fresh_worker.py",
        "src/verifier/domains/contracts/sim_fresh_bootstrap.py",
    ]
    installed = Path(execution.__file__).parents[1]
    for path in paths:
        if (
            files.get(path)
            != bytes_digest(
                (installed / path.removeprefix("src/verifier/")).read_bytes()
            )
            or "file:" + path not in row["surfaces"]
        ):
            raise ValueError("PACKAGE_MIGRATION_MEASUREMENT_IMPLEMENTATION_DIFFERS")
    evidence = [{"path": path, "sha256": files[path]} for path in paths]
    reason = "The owned fresh transition meter acquires and validates thread CPU nanoseconds and peak traced Python allocation bytes; software resource observations require both MEASUREMENT and SENSOR roles, not physical calibration claims."
    if row.get("object_id") == "vstd-simulation":
        reviewed = {
            kind: _canonical_review_selection(
                root,
                row,
                files,
                package_namespace_review,
                kind,
                "PACKAGE_MIGRATION_MEASUREMENT",
                refresh_reviewed=refresh_reviewed,
            )
            for kind in ("MEASUREMENT", "SENSOR")
        }
        selected = {
            "object_id": row["object_id"],
            "mechanism": execution.ADAPTER,
            "reason": reason,
            "evidence": evidence,
        }
        checks = namespace.setdefault("execution_checks", [])
        staged_checks = deepcopy(checks)
        _upsert_execution_check(
            staged_checks, selected, refresh_reviewed=refresh_reviewed
        )
        for kind, selection in reviewed.items():
            row["classification"][kind] = selection["decision"]
            row["obligations"].update(selection["bindings"])
            if row.get("kind") != kind and kind not in row["specializations"]:
                row["specializations"].append(kind)
        checks[:] = staged_checks
        return
    decision = {"status": "APPLIES", "reason": reason, "evidence": evidence}
    for kind in ("MEASUREMENT", "SENSOR"):
        previous = row["classification"][kind]
        if _review_decision_conflicts(
            previous, decision, refresh_reviewed=refresh_reviewed
        ):
            raise ValueError("PACKAGE_MIGRATION_MEASUREMENT_DECISION_CONFLICT")
    declarations = {
        "MEASUREMENT-0.1-phenomenon-and-method": {
            "phenomenon": "Resource use within each selected finite interpreter transition, not validation or process startup.",
            "method": "CPython thread_time_ns differences and per-transition tracemalloc peak readings.",
            "source": "Fresh source-loaded sim_fresh_worker validated by sim_resource_fresh and its closed bootstrap.",
            "observation_vs_estimate": "Direct local instrument readings, not budget counters or extrapolated physical-device usage.",
        },
        "MEASUREMENT-0.2-units-time-and-uncertainty": {
            "units": "Thread CPU nanoseconds and peak traced Python allocation bytes; no total resident memory or whole-device claim.",
            "reference_frame": "The isolated worker's executing thread and Python allocation tracer, indexed by trajectory step.",
            "observation_time": "Each transition interval; elapsed thread time is not a wall-clock timestamp.",
            "arrival_time": "Parent receives the bounded completed process response; no absolute arrival timestamp or latency guarantee is exported.",
            "uncertainty": "Instrument resolution, tracer overhead, host honesty and calibration are not established; no zero-error physical accuracy claim.",
        },
        "MEASUREMENT-0.3-validity-and-missingness": {
            "validity": "Exact method/interpreter, source bindings, step coverage and state digests; non-boolean integer metrics in the declared bounds.",
            "missingness": "Unavailable execution yields UNKNOWN in certificate recheck; malformed captures refute, never fill missing metrics with zero.",
            "freshness": "New challenge and execution per invocation; no historical-record correspondence or wall-age guarantee.",
            "provenance": "Closed checked source bytes compile in the worker; parent rechecks loaded manifest and current sources, not a collector signature.",
        },
        "SENSOR-0.1-acquisition-and-observations": {
            "acquisition": "Isolated CPython transition execution with per-step thread clock and allocation tracer acquisition.",
            "phenomena": "Executing-thread CPU interval and traced Python allocation peak within that transition.",
            "measurements": "Indexed input/output state digests, thread_cpu_ns and traced_peak_bytes, with run identity.",
            "deployment": "Local source-loaded subprocess under the invoking host; not hostile-host isolation or an external physical transducer.",
        },
        "SENSOR-0.2-calibration-and-envelope": {
            "calibration_applicability": "Physical metrology calibration is outside the declared software-counter interpretation claim; any accuracy or external phenomenon claim needs additional evidence.",
            "calibration_evidence": "Controlled instrument inputs check software arithmetic and interval placement, not OS clock accuracy or tracer completeness.",
            "operating_range": "CPython finite replay bounds: at most 100000 operations and 4096 items; accepted nonnegative metrics through 2**63-1.",
            "drift": "Exact implementation and interpreter bindings detect changed selections; numerical clock drift is neither measured nor certified.",
        },
        "SENSOR-0.3-sampling-and-faults": {
            "sampling": "One before/after thread-clock pair and allocation peak per transition; replay validation precedes tracing.",
            "latency": "Selected subprocess timeout is 15 seconds; no real-time delivery guarantee.",
            "fault_detection": "Clock, transition, tracer, process and binding failures cannot produce a validated complete capture.",
            "recovery": "Finally stops tracing after started acquisition; another recheck starts a new process. No in-place repair or failover claim.",
        },
    }
    bindings = {
        name: {"reason": reason, "evidence": evidence, "declaration": answers}
        for name, answers in declarations.items()
    }
    for name, binding in bindings.items():
        previous = row["obligations"].get(name)
        if _review_binding_conflicts(
            previous, binding, refresh_reviewed=refresh_reviewed
        ):
            raise ValueError("PACKAGE_MIGRATION_MEASUREMENT_DECLARATION_CONFLICT")
    selected = {
        "object_id": row["object_id"],
        "mechanism": execution.ADAPTER,
        "reason": reason,
        "evidence": evidence,
    }
    checks = namespace.get("execution_checks", [])
    staged_checks = deepcopy(checks)
    _upsert_execution_check(
        staged_checks, selected, refresh_reviewed=refresh_reviewed
    )
    # Validate every existing decision before writing either role.
    for kind in ("MEASUREMENT", "SENSOR"):
        row["classification"][kind] = deepcopy(decision)
        if row.get("kind") != kind and kind not in row["specializations"]:
            row["specializations"].append(kind)
    row["obligations"].update(bindings)
    namespace.setdefault("execution_checks", [])[:] = staged_checks


def _select_token_asset(
    root: Path,
    namespace: dict,
    row: dict,
    files: dict[str, str],
    *,
    refresh_reviewed: bool = False,
) -> None:
    """Bind the reviewed token implementation to finite ASSET behavior."""
    from verifier.runtime import token_asset_execution as execution

    if row.get("object_id") != "vstd-token":
        raise ValueError("PACKAGE_MIGRATION_ASSET_OWNER_DIFFERS")
    path = execution.IMPLEMENTATION
    installed = Path(execution.__file__).parents[1] / path.removeprefix(
        "src/verifier/"
    )
    if (files.get(path) != bytes_digest(installed.read_bytes())
            or "file:" + path not in row.get("surfaces", [])):
        raise ValueError("PACKAGE_MIGRATION_ASSET_IMPLEMENTATION_DIFFERS")
    reviewed = _canonical_review_selection(
        root, row, files, package_original_review_computation, "ASSET",
        "PACKAGE_MIGRATION_ASSET", refresh_reviewed=refresh_reviewed,
    )
    owned_paths = package_original_review_computation.review_document()[
        "vstd-token"
    ]["owned_paths"]
    specimen_path = execution.PACKAGE_SPECIMEN_PATH
    if (files.get(specimen_path) != execution.PACKAGE_SPECIMEN_SHA256
            or "file:" + specimen_path not in row["surfaces"]
            or row["payload"] != execution.read_package_specimen(root).payload):
        raise ValueError("PACKAGE_MIGRATION_TOKEN_SPECIMEN_DIFFERS")
    evidence = [{"path": owned, "sha256": files[owned]}
                for owned in owned_paths]
    reason = (
        "Explicit synthetic retained capability-token specimen for Verifier package self-test. "
        "The typed selected record commits the retained inventory and epochs; the selected input bytes are separate. "
        "Issuer authority, real custody, redemption, application enforcement, supply conservation, and backing remain NOT_ESTABLISHED."
    )
    selected = {"object_id": row["object_id"], "mechanism": execution.ADAPTER,
                "reason": reason, "evidence": evidence}
    checks = namespace.setdefault("execution_checks", [])
    staged_checks = deepcopy(checks)
    _upsert_execution_check(
        staged_checks, selected, refresh_reviewed=refresh_reviewed
    )
    row["classification"]["ASSET"] = reviewed["decision"]
    row["obligations"].update(reviewed["bindings"])
    if row.get("kind") != "ASSET" and "ASSET" not in row["specializations"]:
        row["specializations"].append("ASSET")
    checks[:] = staged_checks


def _select_emulator_control(
    root: Path,
    namespace: dict,
    row: dict,
    files: dict[str, str],
    *,
    refresh_reviewed: bool = False,
) -> None:
    """Bind one software emulator to both control roles without physical claims."""
    from verifier.runtime import emulator_control_execution as execution

    if row.get("object_id") != "vstd-firmware-emulator-accounting":
        raise ValueError("PACKAGE_MIGRATION_EMULATOR_CONTROL_OWNER_DIFFERS")
    path = execution.IMPLEMENTATION
    installed = Path(execution.__file__).parents[1] / path.removeprefix(
        "src/verifier/"
    )
    if (files.get(path) != bytes_digest(installed.read_bytes())
            or "file:" + path not in row.get("surfaces", [])):
        raise ValueError("PACKAGE_MIGRATION_EMULATOR_CONTROL_IMPLEMENTATION_DIFFERS")
    reviewed = {
        kind: _canonical_review_selection(
            root, row, files, package_semantic_review_records, kind,
            "PACKAGE_MIGRATION_EMULATOR_CONTROL",
            refresh_reviewed=refresh_reviewed,
        )
        for kind in ("CONTROLLER", "ACTUATOR")
    }
    evidence = [{"path": path, "sha256": files[path]}]
    reason = (
        "The reviewed reference emulator implements finite software controller "
        "and actuator transitions. TEST_HMAC_FIXTURE, typed simulated feedback "
        "and rollback checks do not establish physical actuation, calibration, "
        "stability, attestation or a physical safe state."
    )
    selected = {"object_id": row["object_id"], "mechanism": execution.ADAPTER,
                "reason": reason, "evidence": evidence}
    checks = namespace.setdefault("execution_checks", [])
    staged_checks = deepcopy(checks)
    _upsert_execution_check(
        staged_checks, selected, refresh_reviewed=refresh_reviewed
    )
    for kind, selection in reviewed.items():
        row["classification"][kind] = selection["decision"]
        row["obligations"].update(selection["bindings"])
        if row.get("kind") != kind and kind not in row["specializations"]:
            row["specializations"].append(kind)
    checks[:] = staged_checks


def _capture_source_inventory(root: Path) -> dict:
    """Capture the exact current candidate bytes that decided evidence binds to.

    Every call captures afresh: no manifest coordinate or earlier census is
    reused, and a refused or unreadable census yields no inventory rather than
    an empty one that would bind nothing.
    """
    try:
        census = self_polish_estate.capture_candidate_source_census(root)
        inventory = {row["path"]: row["sha256"] for row in census["files"]}
        census_digest = census["census_digest"]
    except (OSError, KeyError, TypeError, ValueError) as exc:
        code = (
            str(exc)
            if isinstance(exc, self_polish_estate.EstateError)
            else type(exc).__name__
        )
        return {
            "inventory": None,
            "census_digest": None,
            "unavailable": "PACKAGE_MIGRATION_SOURCE_INVENTORY_UNAVAILABLE:" + code,
        }
    return {
        "inventory": inventory,
        "census_digest": census_digest,
        "unavailable": None,
    }


def _bind_source_inventory(opening: dict, closing: dict) -> dict:
    """Decide whether the opening census still describes the bytes that were read.

    Only BOUND lets decided evidence bind.  Its inventory is the opening capture,
    which the closing capture shows unchanged across generation.
    """
    if opening["unavailable"] is not None:
        status = "UNAVAILABLE"
    elif closing["unavailable"] is not None:
        status = "CLOSING_UNAVAILABLE"
    elif closing["census_digest"] != opening["census_digest"]:
        status = "MUTATED"
    else:
        status = "BOUND"
    return {
        "status": status,
        "opening_census_digest": opening["census_digest"],
        "closing_census_digest": closing["census_digest"],
        "unavailable": opening["unavailable"] or closing["unavailable"],
        "inventory": opening["inventory"] if status == "BOUND" else None,
    }


def _public_source_binding(binding: dict | None) -> dict:
    """Report the binding's status and digests without the inventory bytes."""
    if binding is None:
        return {
            "status": "ABSENT",
            "opening_census_digest": None,
            "closing_census_digest": None,
            "unavailable": None,
        }
    return {key: value for key, value in binding.items() if key != "inventory"}


def _unknown_original_kind_closure(diagnostic: str) -> dict:
    """Return the bounded UNKNOWN closure for a denominator that cannot bind.

    No per-cell list is emitted: an unbound or refused input is not a decided
    gap, so it must not be counted as one.
    """
    question_count = package_original_kind_catalog.ORIGINAL_KIND_QUESTION_DENOMINATOR
    return {
        "status": "UNKNOWN",
        "question_count": question_count,
        "decided_count": 0,
        "unresolved_count": question_count,
        "unresolved": [],
        "next_unresolved": None,
        "diagnostic": diagnostic,
    }


def _original_kind_closure(
    row_index: dict,
    *,
    root: str | Path | None,
    exact_rows: bool,
    source_binding: dict | None,
    consequence_graph: dict[str, Any] | None = None,
    selection_namespace: dict[str, Any] | None = None,
) -> tuple[dict, list[dict]]:
    """Assess original-kind cells against one bound source inventory, or fail UNKNOWN.

    Any input that cannot bind the exact denominator (catalog refusal, object
    denominator drift, absent or non-BOUND inventory) yields UNKNOWN without
    enumerating cells.  Only a closure computed against the bound inventory
    contributes its exact unresolved coordinates.
    """
    expected_object_count = (
        package_original_kind_catalog.ORIGINAL_KIND_QUESTION_DENOMINATOR
        // len(package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS)
    )
    if not exact_rows or len(row_index) != expected_object_count:
        return (
            _unknown_original_kind_closure(
                "PACKAGE_ORIGINAL_KIND_CATALOG_OBJECT_DENOMINATOR_DIFFERS:"
                + str(len(row_index))
            ),
            [],
        )
    inventory = None if source_binding is None else source_binding.get("inventory")
    if inventory is None:
        status = "ABSENT" if source_binding is None else source_binding["status"]
        return (
            _unknown_original_kind_closure(
                "PACKAGE_ORIGINAL_KIND_SOURCE_INVENTORY_" + status
            ),
            [],
        )
    if root is None:
        return (
            _unknown_original_kind_closure(
                "PACKAGE_ORIGINAL_KIND_CATALOG_VALIDATED_ROOT_ABSENT"
            ),
            [],
        )
    try:
        from verifier.runtime import package_original_kind_catalog_experiments_hardware as experiment_catalog

        enrollment = {}
        experiment_selected = experiment_catalog.experiment_catalog_documentary_selected(row_index)
        fixture_selected = package_original_kind_catalog.fixture_ledger_actor_selected(row_index)
        schema_selected = package_original_kind_catalog.explanation_schema_actor_selected(row_index)
        component_schema_selected = package_original_kind_catalog.component_index_schema_actor_selected(row_index)
        metadata_provider = package_original_kind_catalog.repository_assets
        metadata_roles = metadata_provider.metadata_schema_roles_selected(row_index)
        policy_selected = metadata_provider.document_policy_enrollment_present(row_index)
        if (experiment_selected or fixture_selected or schema_selected
                or component_schema_selected or metadata_roles or policy_selected):
            from verifier.runtime.tier_zero_reasoning import integration as reason_integration

            selection = reason_integration.select_root_reasons(Path(root))
            selected_kinds = {}
            if experiment_selected:
                selected_kinds[experiment_catalog._EXPERIMENT_CATALOG_OWNER] = (
                    experiment_catalog._EXPERIMENT_CATALOG_KIND_BOUNDARIES
                )
                enrollment["experiment_catalog_reason_selection"] = selection
            if fixture_selected:
                selected_kinds[package_original_kind_catalog._FIXTURE_LEDGER_OWNER] = {
                    package_original_kind_catalog._FIXTURE_LEDGER_KIND,
                }
                enrollment["fixture_ledger_reason_selection"] = selection
            if schema_selected:
                selected_kinds[package_original_kind_catalog._EXPLANATION_SCHEMA_ACTOR_OWNER] = {
                    package_original_kind_catalog._EXPLANATION_SCHEMA_ACTOR_KIND,
                }
                enrollment["explanation_schema_reason_selection"] = selection
            if component_schema_selected:
                selected_kinds[package_original_kind_catalog._COMPONENT_INDEX_SCHEMA_ACTOR_OWNER] = {"ACTOR"}
                enrollment["component_index_schema_reason_selection"] = selection
            if metadata_roles:
                for owner, kind in metadata_roles:
                    selected_kinds.setdefault(owner, set()).add(kind)
                enrollment["metadata_schema_reason_selection"] = selection
                enrollment["metadata_schema_selection_namespace"] = selection_namespace
            if policy_selected:
                for scope in metadata_provider.document_policy_cohorts():
                    if metadata_provider.retained_document_policy_selected(row_index, scope):
                        for owner, kind in metadata_provider.document_policy_role_keys(scope):
                            selected_kinds.setdefault(owner, set()).add(kind)
                enrollment["document_policy_reason_selection"] = selection
                enrollment["document_policy_selection_namespace"] = selection_namespace
            answers = reason_integration.documented_applicability_answers(
                selection, [row_index[owner] for owner in selected_kinds],
            )
            enrollment["consequence_graph"] = consequence_graph
            enrollment["documented_retention_keys"] = frozenset(
                (answer["object_id"], answer["object_kind"])
                for answer in answers
                if answer["object_kind"] in selected_kinds[answer["object_id"]]
            )
        closure = package_original_kind_catalog.admission_closure_report(
            row_index, root=root, source_inventory=inventory, **enrollment,
        )
    except (OSError, ValueError) as exc:
        return (
            _unknown_original_kind_closure(
                "PACKAGE_ORIGINAL_KIND_CATALOG_REFUSED:" + str(exc)
            ),
            [],
        )
    return closure, list(closure["unresolved"])


def _review_gap_report(
    document: dict,
    *,
    root: str | Path | None = None,
    source_binding: dict | None = None,
) -> dict:
    """Expose exact remaining Tier-0 questions without claiming admission.

    ``source_binding`` is the migration's opening/closing census binding; decided
    original-kind evidence binds only when it is BOUND.  A compact version-6
    namespace carries evidence as digest selectors, so it is expanded first: a
    selector is never evidence itself.
    """
    review_gaps = []
    incomplete_obligations = []
    unowned_evidence = []
    namespace = document["namespace"]
    if (
        type(namespace) is dict
        and namespace.get("schema_version") == namespace_manifest.COMPACT_SCHEMA
    ):
        namespace = namespace_manifest.normalize_manifest(namespace)
    object_rows = namespace["objects"]
    for row in object_rows:
        owned_paths = {
            surface.removeprefix("file:")
            for surface in row["surfaces"]
            if surface.startswith("file:")
        }
        for kind, decision in row["classification"].items():
            if decision["status"] == "UNRESOLVED":
                review_gaps.append({"object_id": row["object_id"], "kind": kind})
            for reference in decision["evidence"]:
                if reference["path"] not in owned_paths:
                    unowned_evidence.append(
                        {
                            "object_id": row["object_id"],
                            "binding": "classification:" + kind,
                            "path": reference["path"],
                        }
                    )
        for obligation_id, binding in row["obligations"].items():
            if (
                not binding["reason"].strip()
                or not binding["evidence"]
                or not binding["declaration"]
                or not all(value.strip() for value in binding["declaration"].values())
            ):
                incomplete_obligations.append(
                    {"object_id": row["object_id"], "obligation_id": obligation_id}
                )
            for reference in binding["evidence"]:
                if reference["path"] not in owned_paths:
                    unowned_evidence.append(
                        {
                            "object_id": row["object_id"],
                            "binding": "obligation:" + obligation_id,
                            "path": reference["path"],
                        }
                    )
    row_index = {
        row["object_id"]: row
        for row in object_rows
        if type(row) is dict and type(row.get("object_id")) is str
    }
    original_kind_closure, original_kind_gaps = _original_kind_closure(
        row_index,
        root=root,
        exact_rows=len(row_index) == len(object_rows),
        source_binding=source_binding,
        consequence_graph=namespace.get("consequence_graph", namespace_consequences.EMPTY),
        selection_namespace=namespace,
    )
    present = {(item["object_id"], item["kind"]) for item in review_gaps}
    for item in original_kind_gaps:
        coordinate = (item["object_id"], item["kind"])
        if coordinate not in present:
            review_gaps.append(dict(item))
            present.add(coordinate)
    status = (
        "FAIL"
        if unowned_evidence
        else "UNKNOWN"
        if (
            review_gaps
            or incomplete_obligations
            or original_kind_closure["status"] != "PASS"
        )
        else "PASS"
    )
    return {
        "status": status,
        "unresolved_decision_count": len(review_gaps),
        "unresolved_decisions": review_gaps,
        "incomplete_obligation_count": len(incomplete_obligations),
        "incomplete_obligations": incomplete_obligations,
        "unowned_evidence_count": len(unowned_evidence),
        "unowned_evidence": unowned_evidence,
        "original_kind_closure": original_kind_closure,
        "source_binding": _public_source_binding(source_binding),
    }


def _review_gap_summary(gaps: list[dict[str, Any]]) -> dict[str, Any]:
    """Count recorded review gaps by kind and keep each one for the developer."""
    by_gap: dict[str, int] = {}
    for gap in gaps:
        by_gap[gap["gap"]] = by_gap.get(gap["gap"], 0) + 1
    return {"count": len(gaps), "by_gap": dict(sorted(by_gap.items())), "items": gaps}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--backup", type=Path)
    parser.add_argument(
        "--refresh-unresolved",
        action="store_true",
        help="Rebind only unanswered questions to current bytes; preserve all decided evidence.",
    )
    parser.add_argument(
        "--refresh-reviewed",
        action="store_true",
        help="Explicitly reapply selected source-review catalogs to current bytes while preserving all bindings outside their exact key sets.",
    )
    parser.add_argument(
        "--select-manifest-publication",
        action="store_true",
        help="Select the exact installed private-file experiment for the named manifest writer; never replace an existing selection.",
    )
    parser.add_argument(
        "--select-worker-protocol",
        action="store_true",
        help="Add the reviewed dispatcher PROTOCOL role and its exact private execution; refuse conflicting prior decisions.",
    )
    parser.add_argument(
        "--select-provenance-policy",
        action="store_true",
        help="Add the reviewed owned provenance POLICY role and its finite execution; preserve other roles and refuse conflicting evidence.",
    )
    parser.add_argument(
        "--select-resource-measurement",
        action="store_true",
        help="Add source-reviewed MEASUREMENT and SENSOR roles to the actual fresh SIM meter; never imply physical calibration.",
    )
    parser.add_argument(
        "--select-token-asset",
        action="store_true",
        help="Select the reviewed TOKEN implementation for bounded ASSET replay; never imply authority, custody, redemption or backing.",
    )
    parser.add_argument(
        "--select-emulator-control",
        action="store_true",
        help="Select the reviewed emulator for bounded CONTROLLER and ACTUATOR replay; never imply a physical effect or safe state.",
    )
    parser.add_argument(
        "--select-harness-financial-classification",
        action="store_true",
        help="Apply the reviewed HARNESS LEDGER refutation and TRANSACTION boundary; refuse conflicting prior answers.",
    )
    parser.add_argument(
        "--select-harness-launch-profile",
        action="store_true",
        help="Bootstrap the reviewed HARNESS launch denominator into its manifest payload; later source-only rebinding is automatic.",
    )
    parser.add_argument(
        "--advance-harness-launch-profile",
        action="store_true",
        help="Explicitly replace a selected HARNESS launch review from the exact current frozen catalog; requires --select-harness-launch-profile and --refresh-reviewed.",
    )
    parser.add_argument(
        "--select-source-refresh-binding",
        action="store_true",
        help="Bind the complete non-manifest source census in the current GRAPH so unchanged polish preflight avoids full remigration.",
    )
    parser.add_argument(
        "--select-source-semantic-profile",
        action="store_true",
        help="Bind reviewed answers to location-free Python ASTs and byte-exact other-language sources; later semantic changes require focused review.",
    )
    parser.add_argument(
        "--select-package-namespace-review",
        action="store_true",
        help="Apply the complete source-bound Tier-0 review for the five existing reviewed objects and all installed semantic child objects.",
    )
    parser.add_argument(
        "--select-compiled-consequence-graph",
        action="store_true",
        help="Compile typed external-effect declarations only from exact reviewed ROBOT/FINBOT APPLIES evidence; requires --refresh-reviewed.",
    )
    parser.add_argument(
        "--install-semantic-ownership",
        action="store_true",
        help="Add the audited path-disjoint consequential child objects; ordinary reruns preserve an installed complete catalog.",
    )
    parser.add_argument(
        "--replace-structural-instance-checks",
        action="store_true",
        help="Replace only historical structural certificate selections with the fresh current-package facet replay; retain all nonstructural selections and evidence files.",
    )
    parser.add_argument(
        "--retire-package-graph-instance-check",
        action="store_true",
        help="Retire only the package-root GRAPH-3.1 artifact selection after the exact enriched root, source bindings, and refreshed owned-source representation update prove the fresh adapter basis; leave every artifact file and other selection untouched.",
    )
    parser.add_argument(
        "--record-review-gaps",
        action="store_true",
        help="Record, rather than refuse, review gaps (an unsupported label, paths added after review, a stale reopened answer); unanswered questions stay unanswered and each gap is listed in the report.",
    )
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    target = root / "objects.vstd"
    opening_inventory = _capture_source_inventory(root)
    before, document = namespace_manifest.read_manifest(target)
    review_gaps: list[dict[str, Any]] = []
    migrated = migrate(
        root,
        document,
        record_review_gaps=args.record_review_gaps,
        review_gaps=review_gaps,
        refresh_unresolved=args.refresh_unresolved,
        refresh_reviewed=args.refresh_reviewed,
        select_manifest_publication=args.select_manifest_publication,
        select_worker_protocol=args.select_worker_protocol,
        select_provenance_policy=args.select_provenance_policy,
        select_resource_measurement=args.select_resource_measurement,
        select_token_asset=args.select_token_asset,
        select_emulator_control=args.select_emulator_control,
        select_harness_financial_classification=args.select_harness_financial_classification,
        select_harness_launch_profile=args.select_harness_launch_profile,
        advance_harness_launch_profile=args.advance_harness_launch_profile,
        select_source_refresh_binding=args.select_source_refresh_binding,
        select_source_semantic_profile=args.select_source_semantic_profile,
        select_package_namespace_review=args.select_package_namespace_review,
        select_compiled_consequence_graph=args.select_compiled_consequence_graph,
        install_semantic_ownership=args.install_semantic_ownership,
        replace_structural_instance_checks=args.replace_structural_instance_checks,
        retire_package_graph_instance_check=args.retire_package_graph_instance_check,
    )
    after = canonical_bytes(migrated) + b"\n"
    tier_zero_manifest._strict_json_document(after)
    source_binding = _bind_source_inventory(
        opening_inventory, _capture_source_inventory(root)
    )
    if args.write and source_binding["status"] != "BOUND":
        raise ValueError(
            "PACKAGE_MIGRATION_SOURCE_INVENTORY_" + source_binding["status"]
        )
    if args.write:
        if args.backup is None:
            parser.error("--write requires --backup outside the selected repository")
        backup = args.backup.parent.resolve(strict=True) / args.backup.name
        if backup == root or root in backup.parents or not backup.parent.is_dir():
            parser.error("backup must have an existing parent outside the repository")
        with backup.open("xb") as stream:
            stream.write(before)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=root, prefix=".vstd-migration-", delete=False
            ) as stream:
                temporary = Path(stream.name)
                stream.write(after)
            try:
                current = namespace_manifest.read_manifest(target)[0]
            except (OSError, ValueError) as exc:
                raise ValueError("PACKAGE_MIGRATION_CONCURRENT_CHANGE") from exc
            if current != before:
                raise ValueError("PACKAGE_MIGRATION_CONCURRENT_CHANGE")
            os.replace(temporary, target)
        finally:
            if temporary is not None and temporary.exists():
                temporary.unlink()  # Only this invocation's unpublished file.
    review_report = _review_gap_report(
        migrated, root=root, source_binding=source_binding
    )
    print(
        json.dumps(
            {
                "status": "MIGRATED_DRAFT" if args.write else "PREVIEW",
                "before_digest": bytes_digest(before),
                "after_digest": bytes_digest(after),
                "bytes": len(after),
                "objects": [
                    {
                        "id": row["object_id"],
                        "kind": row["kind"],
                        "surfaces": len(row["surfaces"]),
                    }
                    for row in migrated["namespace"]["objects"]
                ],
                "slot_count": migrated["obligation_denominator"]["slot_count"],
                "route_count": migrated["obligation_denominator"]["route_count"],
                "tier_zero_review": review_report,
                "review_gaps": _review_gap_summary(review_gaps),
                "instance_check_transition": _instance_check_transition(
                    document, migrated
                ),
                "claim_boundary": "Migration is not admission. Applicability, declarations and discovery gaps must be resolved.",
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
