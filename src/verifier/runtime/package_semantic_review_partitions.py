"""Source-bound Tier-0 reviews for audited source ownership partitions.

Terminology: Java unit test report format (JUnit).

The ownership partitions answer which object owns each source path.  This
module answers the separate Tier-0 semantic-review question for those exact
bytes: which of the twelve added consequence kinds apply, which are refuted by
a literal per-object basis, which remain UNRESOLVED, why, and which declaration
fields are required for every applicable kind.

The review is declarative and fail closed.  It does not execute a mechanism or
establish that a declaration is true.  A kind is APPLIES only when an explicit
primary or specialization label says so, DOES_NOT_APPLY only when the literal
refutation catalog names that exact object and kind, and UNRESOLVED otherwise.
Omission is never a refutation.  Applying the review validates the complete
source denominator before and after semantic preflight, preserves only exact
current bindings, and mutates only a deep copy after every object has passed.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
from pathlib import Path
import re
from typing import Any, Mapping

from verifier.runtime import package_original_kind_catalog_runtime as _original_kind
from verifier.runtime import package_semantic_ownership as _ownership
from verifier.runtime import package_semantic_review_operations as _shared
from verifier.runtime.package_semantic_ownership_domains import (
    DOMAIN_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_experiments import (
    EXPERIMENT_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_hardware_interop import (
    HARDWARE_INTEROP_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_model import SemanticOwnershipSpec
from verifier.runtime.package_semantic_ownership_python_apps import (
    PYTHON_APPS_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_public_cli import (
    PUBLIC_CLI_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_repository_assets import (
    REPOSITORY_ASSET_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_scripts_examples import (
    SCRIPT_EXAMPLE_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_normative_assets import (
    AGENCY_CROSSWALK_ADDITIVE_APPLIES,
    NORMATIVE_ASSET_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_tests_fixtures import (
    TEST_FIXTURE_OWNERSHIP_SPECS,
)


REVIEW_KINDS = _shared.REVIEW_KINDS
# The denominator text is repeated in every reason and declaration of an object, so a long
# inline path list is multiplied by hundreds of fields in objects.vstd.  Above this length the
# text carries the path count and the sha256 of the path list; every path and file digest stays
# bound by each cell's evidence.  Lowered from 2,048 so the regenerated receipt fits the 32 MiB
# invariant (about 980 KB saved on the 2026-10-16 regeneration, which was 274 KB over).
MAX_INLINE_SOURCE_DENOMINATOR_CHARS = 512
PARTITION_SPECS: tuple[SemanticOwnershipSpec, ...] = (
    *HARDWARE_INTEROP_OWNERSHIP_SPECS,
    *PYTHON_APPS_OWNERSHIP_SPECS,
    *DOMAIN_OWNERSHIP_SPECS,
    *EXPERIMENT_OWNERSHIP_SPECS,
    *PUBLIC_CLI_OWNERSHIP_SPECS,
    *REPOSITORY_ASSET_OWNERSHIP_SPECS,
    *SCRIPT_EXAMPLE_OWNERSHIP_SPECS,
    *NORMATIVE_ASSET_OWNERSHIP_SPECS,
    *TEST_FIXTURE_OWNERSHIP_SPECS,
)
PARTITION_OBJECT_IDS = tuple(spec.object_id for spec in PARTITION_SPECS)
# Central rows defined inside the aggregate ownership module.  Their identities
# come from the literal original-kind audit inventory, not from a complement of
# the imported partitions, so a row dropped from or added to either side fails.
# Four explicit cohorts join the local catalog; all original questions remain
# in the complete retained audit. The first cohort and its 128 local objects stay exact.
_CURRENT_OWNER_HANDOFF_IDS = frozenset(("vstd-event", "vstd-space", "vstd-time"))
_SECOND_OWNER_HANDOFF_IDS = frozenset(("vstd-hypergraph", "vstd-owner", "vstd-training"))
_IDENTITY_OWNER_HANDOFF_IDS = frozenset(("vstd-identity",))
_FINITE9_OWNER_HANDOFF_IDS = frozenset(('vstd-actor', 'vstd-agent', 'vstd-architecture', 'vstd-benchmark', 'vstd-bot', 'vstd-collective', 'vstd-human', 'vstd-receipt', 'vstd-role'))
_ENVIRONMENT_OWNER_HANDOFF_IDS = frozenset(("vstd-environment",))
_GRAPH_OWNER_HANDOFF_IDS = frozenset(("vstd-package-graph",))
_HARNESS_OWNER_HANDOFF_IDS = frozenset(("vstd-harness",))
_FIRST_COHORT_LOCAL_OBJECT_IDS = frozenset(
    row.object_id for row in _original_kind.RUNTIME_ORIGINAL_KIND_AUDITS
) | _CURRENT_OWNER_HANDOFF_IDS
_LOCAL_OBJECT_IDS = _FIRST_COHORT_LOCAL_OBJECT_IDS | _SECOND_OWNER_HANDOFF_IDS | _IDENTITY_OWNER_HANDOFF_IDS | _FINITE9_OWNER_HANDOFF_IDS | _ENVIRONMENT_OWNER_HANDOFF_IDS | _GRAPH_OWNER_HANDOFF_IDS | _HARNESS_OWNER_HANDOFF_IDS
_LOCAL_OWNERSHIP_SPECS: tuple[SemanticOwnershipSpec, ...] = tuple(
    spec
    for spec in _ownership.SEMANTIC_OWNERSHIP_SPECS
    if spec.object_id in _LOCAL_OBJECT_IDS
)

# Additional applicability must be exceptional and source-audited.  The domain
# grounding specimen declares AGENT/BOT and TRANSACTION on the same owner.  The
# consequence graph therefore requires the additive FINBOT role even though
# its retained fixtures establish no real-money authority or effect.
_VERIFICATION_WORKFLOW = "vstd-github-verification-workflow-protocols"
_MANIFEST_MIGRATION_CONTROLLER = "vstd-package-manifest-migration-controller"


SOURCE_AUDITED_APPLICABILITY_BASIS: tuple[tuple[str, str, str], ...] = (
    (
        _VERIFICATION_WORKFLOW,
        "ACTUATOR",
        _VERIFICATION_WORKFLOW + " applies as ACTUATOR at its declared GitHub runner "
        "command and file boundaries: the workflow submits a Git fetch and writes "
        "platform and coverage artifacts through named steps. Successful commands, "
        "remote changes and artifact uploads require separate run evidence.",
    ),
    (
        _VERIFICATION_WORKFLOW,
        "MEASUREMENT",
        _VERIFICATION_WORKFLOW + " applies as MEASUREMENT for its declared platform "
        "environment record and branch-coverage reports. Those outputs describe "
        "the selected runner and tested code. Their accuracy, freshness and "
        "successful production require separate run evidence.",
    ),
    (
        _VERIFICATION_WORKFLOW,
        "SENSOR",
        _VERIFICATION_WORKFLOW + " applies as SENSOR at its inline Python acquisition "
        "of platform, interpreter and GitHub runner variables. The workflow "
        "declares the acquisition boundary and mismatch checks. Actual values "
        "and successful capture require separate run evidence.",
    ),
    (
        _VERIFICATION_WORKFLOW,
        "CONTROLLER",
        _VERIFICATION_WORKFLOW + " applies as CONTROLLER because the platform "
        "evidence-boundary check outcome gates the raw-evidence upload and skipped "
        "test summary, and job dependencies control downstream work on the runner. "
        "This declares conditional intervention within the workflow.",
    ),
    (
        _VERIFICATION_WORKFLOW,
        "TRANSACTION",
        _VERIFICATION_WORKFLOW + " applies as TRANSACTION at the named runner file "
        "and artifact upload boundaries. Evidence capture, test reports, verification "
        "and uploads are separate steps with explicit partial completion.",
    ),
    (
        _MANIFEST_MIGRATION_CONTROLLER,
        "LEDGER",
        _MANIFEST_MIGRATION_CONTROLLER + " applies as LEDGER for the discrete "
        "manifest-transition history. The controller records a prepared receipt, "
        "binds it to the selected backup and commit, and reads exact records when "
        "reconciling an interrupted transition.",
    ),
    (
        "vstd-domain-grounding-specimen",
        "FINBOT",
        "vstd-domain-grounding-specimen applies as FINBOT because its exact owned "
        "source combines declared AGENT and BOT decision roles with the owner's "
        "TRANSACTION specialization. This preserves the typed financial-decision "
        "boundary without claiming real-money authority, exposure, settlement, or effect.",
    ),
    *tuple(
        (
            "vstd-agency-surface-crosswalk-assets",
            kind,
            "vstd-agency-surface-crosswalk-assets: the sole authored reasons.vstd "
            "conservatively selects APPLIES for "
            + kind
            + " on the exact agency crosswalk, so its obligations remain required. "
            "This source-audited applicability decision establishes neither subject "
            "instantiation nor external effect.",
        )
        for kind in AGENCY_CROSSWALK_ADDITIVE_APPLIES
    ),
)

# These exact cells cannot be refuted because the owned sources invoke or
# forward caller-controlled callables without an enforceable purity/effect
# contract. Their intended lookup, digest, or cancellation purpose does not
# prove that an arbitrary supplied implementation is effect-free.
UNCHECKED_EXTERNAL_CALLABLE_BASIS: tuple[tuple[str, str, str], ...] = (
    (
        "vstd-provider-control-plane-evidence-protocol",
        "ACTUATOR",
        "src/verifier/hardware/provider_evidence.py directly invokes the supplied "
        "key_resolver without a purity or effect contract.",
    ),
    (
        "vstd-hardware-attestation-verifier",
        "ACTUATOR",
        "src/verifier/hardware/attestation.py directly invokes the supplied "
        "key_resolver without a purity or effect contract.",
    ),
    (
        "vstd-hardware-accounting-continuity-ledger",
        "ACTUATOR",
        "src/verifier/hardware/continuity.py directly invokes the supplied "
        "key_resolver for event and anchor verification without a purity or effect contract.",
    ),
    (
        "vstd-hardware-provenance-graph-attachment",
        "ACTUATOR",
        "src/verifier/hardware/provenance.py forwards the supplied key_resolver into "
        "receipt and provider verification without a purity or effect contract.",
    ),
    (
        "vstd-hardware-receipt-validator",
        "ACTUATOR",
        "src/verifier/hardware/validation.py forwards the supplied key_resolver into "
        "attestation, provider, and continuity verification without a purity or effect contract.",
    ),
    (
        "vstd-retained-selection-policy",
        "ACTUATOR",
        "src/verifier/domains/contracts/retained_selection.py invokes the supplied "
        "current_digest callable without a purity or effect contract.",
    ),
    (
        "vstd-retained-execution-measurement",
        "ACTUATOR",
        "src/verifier/domains/contracts/spacetime_execution.py repeatedly invokes the "
        "supplied cancelled callback without a purity or effect contract.",
    ),
    (
        "vstd-sim-host-time-mapping-verifier",
        "ACTUATOR",
        "src/verifier/domains/contracts/spacetime_mapping.py repeatedly invokes the "
        "supplied cancelled callback without a purity or effect contract.",
    ),
)

# This public namespace is only import/export syntax in its owned bytes, but the
# routes it exposes include the mutable VirtualVSTDAccelerator and callback-
# invoking artifact-trace operation. ACTUATOR cannot be refuted from the
# absence of a direct call in the two __init__.py files.
EXPOSED_EFFECT_ROUTE_BASIS: tuple[tuple[str, str, str], ...] = (
    (
        "vstd-hardware-public-api",
        "ACTUATOR",
        "src/verifier/hardware/__init__.py exports VirtualVSTDAccelerator and "
        "issue_artifact_trace, while src/verifier/hardware/adapters/__init__.py "
        "exports adapter classes; their reachable methods can mutate virtual state, "
        "invoke caller-supplied callbacks, or query host mechanisms, so re-export-only "
        "owned syntax does not establish an effect-free public route.",
    ),
)

OPEN_STATIC_METADATA_BASIS: tuple[tuple[str, str, str], ...] = (
    (
        "vstd-documentation-derived-metadata",
        "ACTUATOR",
        "The bounded ACTUATOR refutation scan encounters an actuator boundary "
        "identifier in the owned descriptive metadata, so the scan cannot establish "
        "non-applicability. Retain any applicable obligations without asserting "
        "an actuator, an execution, a physical effect, authority, or checker PASS.",
    ),
)

# The source audits above establish why these nine ACTUATOR cells cannot be
# refuted; they do not establish that an effect occurred. The sole authored
# reasons.vstd therefore makes the conservative Tier-0 decision: retain each
# obligation as APPLIES while making no mechanism, effect, authority, or
# checker-success claim.
OBLIGATION_RETENTION_APPLICABILITY_BASIS: tuple[tuple[str, str, str], ...] = tuple(
    (
        object_id,
        kind,
        object_id
        + " applies as "
        + kind
        + " because the sole authored reasons.vstd conservatively retains the "
        "obligation: "
        + source_reason
        + " This APPLIES decision asserts neither that an external effect occurred "
        "nor that a mechanism, authority, physical consequence, checker PASS, or "
        "Tier-1-plus fulfillment was established.",
    )
    for object_id, kind, source_reason in (
        *UNCHECKED_EXTERNAL_CALLABLE_BASIS,
        *EXPOSED_EFFECT_ROUTE_BASIS,
        *OPEN_STATIC_METADATA_BASIS,
    )
)

# Source-audited literal assignments for the exact current partition objects.
# Each tuple names every kind explicitly refuted for that one object.  This is
# intentionally verbose data: runtime code never obtains a refutation by taking
# the complement of an applicable label.  A future object or kind absent here
# remains UNRESOLVED until a new current-source audit adds a literal assignment.
REFUTED_KINDS_BY_OBJECT: tuple[tuple[str, tuple[str, ...]], ...] = (
    ('vstd-hardware-public-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-generic-accelerator-evidence-sensor', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-provider-control-plane-evidence-protocol', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-hardware-evidence-records', ('TRANSACTION', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-hardware-attestation-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-hardware-claim-conformance-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-hardware-accounting-continuity-ledger', ('TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-hardware-provenance-graph-attachment', ('LEDGER', 'MARKET', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-accelerator-profile-registry', ()),
    ('vstd-temporal-comb-measurement', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-artifact-trace-protocol', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-hardware-receipt-validator', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-interoperability-public-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-interoperability-component-catalog', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-component-index-storage', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-interoperability-validation-planning-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-selected-digest-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-authority-composition-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-silo-composition-qualification', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-typed-formation-wire-protocol', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-typed-formation-certificate-producer', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-typed-formation-checker', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-typed-formation-receipt', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-source-grounding-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-relation-boundary-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-bounded-completeness-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-proposition-transfer-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-geometry-consistency-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-graph-topology-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-global-cycle-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-runtime-authority-correspondence', ('ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-untraversability-verifier', ('LEDGER', 'ASSET', 'MARKET', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-python-public-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-module-cli-entrypoint', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-consent-package-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-consent-stage-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-corrigibility-package-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-benchmark-suite-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-corrigibility-containment-contracts', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-training-data-contamination-assessor', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-corrigibility-environment-profile', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-corrigibility-provenance-ledger', ('ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-training-checkpoint-ledger', ('ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-model-reproducibility-profile', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-agent-bot-ontology-architecture', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-operator-stop-authentication', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-capability-reward-lock', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-corrigibility-risk-assessor', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-sim-trace-assessor', ('LEDGER', 'ASSET', 'MARKET', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-tesla-cage-contract', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-training-control-profile', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-data-package-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-graph-level-verifier', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-provenance-hypergraph-ledger', ('MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-data-receipt-lifecycle', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-environments-package-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-environment-record-contracts', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-environment-assessor', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-environment-integration-projection', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-environment-specimen-checker', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-environment-synthetic-specimens', ('LEDGER', 'ASSET', 'MARKET', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-experimental-workflow-package-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-github-snapshot-event-adapter', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-experimental-workflow-profile', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-identity-package-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-identity-token-records', ('TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-identity-policy-evaluator', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-identity-adversarial-audit', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-layer4-package-api', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-refutation-surface-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-refutability-closure-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-schema-package-marker', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-domains-package-marker', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-domain-carrier-protocols', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-domain-specification-catalog', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-domain-certificate-engine', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-domain-checking-primitives', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-domain-contracts-package-marker', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-object-obligation-inventory', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-mainstay-certificate-engine', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-mainstay-evaluator', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-retained-model-training-arithmetic', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-tier3-statics-evaluator', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-hardware-ownership-eligibility', ('LEDGER', 'TRANSACTION', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-application-requirements-compiler', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-certificate-dependency-controller', ('LEDGER', 'ASSET', 'MARKET', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-consent-certificate-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-object-replay-router', ('LEDGER', 'ASSET', 'MARKET', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-dangerous-pathway-assessor', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-facet-obligation-compiler', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-independence-certificate-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-independence-projection-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-native-child-link-assessor', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-object-address-closure-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-object-facet-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-object-governance-protocol', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-sim-grounding-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-object-lineage-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-object-statics-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-privacy-certificate-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-retained-selection-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-reviewed-conflict-refusal-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-reviewed-singleton-projection-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-selected-native-context-assessor', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-retained-execution-measurement', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-sim-host-time-mapping-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-spacetime-capability-measurement', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-subject-security-chain-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-typed-facet-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-typed-facet-projection-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-artifact-first-mechanism-study', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-experiment-catalog-records', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-github-verdict-neutrality-study-record', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-architecture-documents', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-artifact-audit', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-baseline-encoding-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-benchmark-controller', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-canonical-artifact-io', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-environment-declarations', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-freeze-ledger', ('ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-independent-record-validator', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-instance-corpus', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-metric-contract', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-model-endpoint-harness', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-model-prompt-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-native-verifier-adapters', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-noise-measurement', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-package-marker', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-provenance-record-binding', ('TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-public-result-records', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-regression-harness', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-reserve-verifiers', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-result-classification-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-result-validator', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-route-compiler', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-sat-backend', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-study-governance', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-trial-harness', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-vendored-license-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-vgsat-verifier-contract-protocol', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-public-cli-dispatch', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-retained-facet-policy-inputs', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-retained-graph-statics-policy-input', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-retained-object-facet-requests', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-retained-typed-facet-requests', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-retained-graph-statics-request', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-retained-object-facet-certificates', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-retained-typed-facet-certificates', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-retained-graph-statics-certificate', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-root-uv-dependency-resolution', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-claim-boundary-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-reader-reference', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-core-architecture', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-artifact-interoperability-architecture', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-control-domain-candidates', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-environment-graph-architecture', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-local-tool-protocols', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-remote-submission-protocols', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-user-navigation', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-hosting-protocol', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-adjacent-standards-crosswalks', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-derived-metadata', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-repository-file-and-package-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-repository-citation-metadata', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-repository-legal-notices', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-repository-agent-operating-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-repository-community-governance-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-repository-source-admission-designs', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-repository-overview', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-repository-release-procedure-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-repository-history-and-roadmap', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-github-contribution-form-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-github-external-link-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    (_VERIFICATION_WORKFLOW, ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-github-source-description-workflow-protocol', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-github-promotion-policy-protocols', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-github-documentation-deployment-protocol', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-github-release-workflow-protocol', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-receipt-wire-schema-catalog', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-accelerator-profile-wire-schema', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-generated-distribution-metadata', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-artifact-network-fixture-ledger', ('ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-documentation-site-assembly', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-domain-grounding-specimen', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT')),
    ('vstd-example-catalog-guide', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-example-dataset-gate-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-example-gate-pipeline', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-experiment-index-materialization', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-first-software-workflow-declarations', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-flagship-adversarial-receipts', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-generic-run-specimen', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-geometry-constraint-verifier-specimen', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-graph-topology-specimen', ('LEDGER', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-grounded-certification-specimen', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-interoperability-composition-harness', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-interoperability-planning-harness', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-local-preflight-controller', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-logits-constraint-harness', ('LEDGER', 'ASSET', 'MARKET', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-mainstay-admission-specimen', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-monograph-build-transaction', ('LEDGER', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-package-manifest-migration-controller', ('ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-platform-evidence-recording', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-prdel-self-polish-declarations', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-prdel-source-selection-checks', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-public-reference-generation', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-public-source-policy-gates', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-publication-state-observers', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-pull-request-promotion-policy', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-release-admission-utilities', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-release-artifact-controller', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-risc0-proof-boundary', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-risc0-proof-environment', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-risc0-proof-host-controller', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-risc0-proof-program', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-risc0-recorded-proof', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-comparison-catalog-entry', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-distribution-fetch-controller', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-distribution-staging', ('LEDGER', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-local-log-specimen', ('ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-native-comparison-plan', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-native-execution-harness', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-native-package-marker', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-recorded-comparison-verifier', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-requirement-consistency-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-scitt-source-freeze-transaction', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-selected-validation-guide', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-selected-validation-subjects', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-stored-component-export', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'ROBOT', 'FINBOT')),
    ('vstd-verification-geometry-residual', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-verifier-bootstrap-admission-specimen', ('LEDGER', 'ASSET', 'MARKET', 'CONTROLLER', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-workflow-verdict-neutrality-specimen', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-zero-identity-fixture-corpus', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-zero-identity-policy', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-zero-identity-reference-verifier', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-zero-identity-status-model', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-zizk-reference-guide', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-profile-architecture-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-domain-certification-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-repository-admission-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-package-polish-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-package-self-polish-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-core-application-release-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-language-runner-isolation-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-corrigibility-control-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-prdel-language-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-artifact-control-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-bounded-completeness-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-certificate-dependency-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-consent-protocol-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-dangerous-pathway-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-deriver-self-status-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-finite-authority-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-finite-record-issuance-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-typed-formation-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-global-cycle-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-proposition-transfer-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-public-checkability-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-relation-boundary-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-runtime-authority-correspondence-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-selected-secret-gate-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-source-grounding-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-spacetime-context-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-zero-identity-token-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-artifact-network-wire-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-component-index-data-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-explanation-definition-data-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-native-replay-metadata-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-silo-protocol-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-simulation-risk-receipt-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'POLICY', 'ROBOT', 'FINBOT')),
    ('vstd-competition-evaluation-profile-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-experimental-workflow-profile-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-three-hardware-integration-profile-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-actor-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-agent-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-arch-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-bench-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-bot-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-collective-protocol-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-data-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-env-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-event-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-graph-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-hardware-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-harness-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-human-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-hyper-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-identity-protocol-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-model-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-object-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-owner-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-receipt-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-role-protocol-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-sim-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-space-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-time-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-token-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-train-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-verifier-policy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-independence-privacy-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-current-permission-slot-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-subject-security-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-current-typed-facet-assets', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'PROTOCOL', 'ROBOT', 'FINBOT')),
    ('vstd-test-fixture-harness', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-formation-fixture-corpus', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-test-spacetime-extension-schema', ('LEDGER', 'TRANSACTION', 'ASSET', 'MARKET', 'MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'ROBOT', 'FINBOT')),
    ('vstd-test-current-object-regressions', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-simulation-model-regressions', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-hardware-environment-regressions', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-artifact-evidence-regressions', ('ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-governance-authority-regressions', ('ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-release-publication-regressions', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-prdel-regressions', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-security-privacy-regressions', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-graph-composition-regressions', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-runtime-execution-regressions', ('MARKET', 'ROBOT', 'FINBOT')),
    ('vstd-test-packaging-compatibility-regressions', ('LEDGER', 'ASSET', 'MARKET', 'ROBOT', 'FINBOT')),
)
# Partition objects admitted into the exact union but not yet covered by a literal
# refutation audit.  Every kind they do not explicitly apply to stays UNRESOLVED;
# absence from REFUTED_KINDS_BY_OBJECT is never a refutation.  Each object must be
# listed in exactly one of the two catalogs, so a new object cannot be forgotten.
# Fixed declaration-retention review of the four passive owner snapshots.
# Each reason digest binds an existing sole-ledger decision and its complete
# authored basis. These records authorize no structural role or execution.
FIXTURE_CORPUS_REVIEW_OBJECT_ID = "vstd-test-owner-source-review-corpus"
FIXTURE_CORPUS_REVIEW_SOURCE_DIGESTS = {
    'tests/fixtures/package_polish_asset_source_review/before-owner.json': 'sha256:9dc10b9f3a873b27b1e1159945e3db4516daadea90f9c6de8d03c769d09b20d7',
    'tests/fixtures/package_polish_asset_source_review/provenance.json': 'sha256:cfd49a3ebf3be6f9190a126969c3b2adcfb6748f8e537b4d4418d202d4407bf1',
    'tests/fixtures/packaging_current_owner_review/before-owner.json': 'sha256:e3da3175b08da35c45c061f9ef1df1fd6e286f3a7584156f248a19afb71f3af8',
    'tests/fixtures/packaging_current_owner_review/provenance.json': 'sha256:6c147693b0b5fa3ddacf21f849f572d3cbcc6934dd545133b6a66665c6070050',
}
def fixture_corpus_review_sources(files):
    """Admit only complete historical or LF-successor images of the four records."""
    original = FIXTURE_CORPUS_REVIEW_SOURCE_DIGESTS
    path = "tests/fixtures/packaging_current_owner_review/provenance.json"
    successor = {**original, path: "sha256:050f11544d8b554b2b38004c7e45495089ce0014b8ae2336af428bfeefa5dd2f"}
    for image in (original, successor):
        if all(files.get(key) == pin for key, pin in image.items()):
            return dict(image)
    raise ValueError("PACKAGE_FIXTURE_CORPUS_SOURCE_IMAGE_DIFFERS")


FIXTURE_CORPUS_REVIEW_REASONS = {
    'ACTUATOR': ('tier0-fixture-owner-corpus-actuator', 'sha256:62d23546fbf0ca1e5b849c484316d1a7c5aea0aebb8260dfb598683f52929271'),
    'ASSET': ('tier0-fixture-owner-corpus-asset', 'sha256:68f70f7f57783f8a6cd584896e5de795682e22d7efbd560146a0ef48d0dca8c6'),
    'CONTROLLER': ('tier0-fixture-owner-corpus-controller', 'sha256:6db76c01e9fff7e4721c244adffa6aebe647e94c02517684619a0ba9758dd54d'),
    'FINBOT': ('tier0-fixture-owner-corpus-finbot', 'sha256:6e2c54b14a47ab685dfd97e20645760fe01cbfaba1b4c7db5a4a7a04153bfb13'),
    'LEDGER': ('tier0-fixture-owner-corpus-ledger', 'sha256:7106947b840d09a83c9f65241b97ea528506467b9f7c347760a8287c84a324e4'),
    'MARKET': ('tier0-fixture-owner-corpus-market', 'sha256:a874c9180862f0a975fc1d810cb9c4cca01ac7be65eea5b007095327c44c5b1c'),
    'MEASUREMENT': ('tier0-fixture-owner-corpus-measurement', 'sha256:b761ae5d7882464a2de72fce045295efc2ce7ebd1c687a40998197451bc3bd12'),
    'POLICY': ('tier0-fixture-owner-corpus-policy', 'sha256:2daac2609d2b52c8b664f94b363e6e1bc4a13adf2f0c133c30e2409134cb42f9'),
    'PROTOCOL': ('tier0-fixture-owner-corpus-protocol', 'sha256:b5bdfb7d43605a3ed054aadd8517a022fe666b40b5296b3f2a8dc2d358eeaa60'),
    'ROBOT': ('tier0-fixture-owner-corpus-robot', 'sha256:0b171ba8d8838b04f724d5e43d248a1609735a8cdb7e30ca0c2c98d6a3770e17'),
    'SENSOR': ('tier0-fixture-owner-corpus-sensor', 'sha256:ade893f391d9c22d70391956cbff849d31b8af7079291ab64a687e0dbcd66489'),
    'TRANSACTION': ('tier0-fixture-owner-corpus-transaction', 'sha256:a522ad3c5f6a1e47fc3fe4c7a9a5a556de2b33f303f249102720e0179622bae9'),
}
# Typed declarations appended to the sole ledger for exact retained test demands.
TEST_OWNER_DECLARATION_RETENTION = {
    'vstd-test-artifact-evidence-regressions': {
        'LEDGER': (
            'tier0-ledger-vstd-test-artifact-evidence-regressions-f68506affd28',
            'review-decl-artifact-evidence-regressions-ledger',
            'sha256:916526a0af828899d8ff9a1ab5262f7efe52ef5996fba14deb824cf570842633',
            {
                'tests/test_evidence_bound_assurance.py': 'sha256:bbb78d3ce9a39e2409bce9e6e6f650ae9895254fc18bbe952422608c49e0906c',
                'tests/test_issuer_prerequisite_refutations.py': 'sha256:210743dba5c675a9f750b5f80782ab6c9b6efdbab602448bf910dde93beb0188',
            },
        ),
    },
    'vstd-test-governance-authority-regressions': {
        'LEDGER': (
            'tier0-ledger-vstd-test-governance-authority-regressions-9cda1b50cd96',
            'review-decl-governance-authority-regressions-ledger',
            'sha256:b90e4c4a40cce1eec84284fc5c58df3d3fafd0050614d539f57108d765513c37',
            {
                'tests/test_application_requirements.py': 'sha256:308780eb23bcd4ee80ba1bb5ce8a2518b0cfbae06b1c4a5f888343ac1c4cc798',
                'tests/test_package_policy_enforcement_execution.py': 'sha256:012c360003ccac2b41f104010d2260e5e37e2b9a15ed3452341145251c9b0673',
            },
        ),
    },
    'vstd-test-namespace-admission-regressions': {
        'ASSET': (
            'tier0-asset-vstd-test-namespace-admission-regressions-e9ded197dcbb',
            'review-decl-namespace-admission-regressions-asset-matrix-v9',
            'sha256:33f1aedd0d2babef585260b734636c787dea68524a47f38f6ccc0f853dd0f6c1',
            {
                'tests/test_package_contract_profiles.py': 'sha256:413da6e19bc3fcd08b67492175ca82899105af9896278025e929ded99e56c702',
            },
        ),
        'FINBOT': (
            'tier0-finbot-vstd-test-namespace-admission-regressions-d1d3c47d6787',
            'review-decl-namespace-admission-regressions-finbot-marker-retirement',
            'sha256:263be9f0221bb2d86fbb2fe814e9b84472f1685a186e0a88b6e00790c4525e78',
            {
                'tests/test_namespace_consequence_graph.py': 'sha256:2742e6dbbfcb4a4f62e62b2507550a60a855ad261ff76f04daf5d392db8ff095',
            },
        ),
        'LEDGER': (
            'tier0-ledger-vstd-test-namespace-admission-regressions-8ad10512c4bb',
            'review-decl-namespace-admission-regressions-ledger-finite-source-v2',
            'sha256:ff3a2e6b6c70464ce634ba676698a5ab1e1a222e6471332b1ea98f0e75604477',
            {
                'tests/test_namespace_admission.py': 'sha256:07d22bcf08096aecdb4a7560e47a3f8e376324c475a8f38c75749b279939a259',
                'tests/test_package_semantic_review_operations.py': 'sha256:312722ce7c4f49f2539540014b59409c8b93f194876f34728b8deef2b1d90050',
            },
        ),
        'MARKET': (
            'tier0-market-vstd-test-namespace-admission-regressions-6ee3b205e95b',
            'review-decl-namespace-admission-regressions-market-matrix-v9',
            'sha256:8ba83e6bd5ea9469fdb2b58a0ee072ac1081f45d8980708c1a4c6db40c5226a8',
            {
                'tests/test_package_contract_profiles.py': 'sha256:413da6e19bc3fcd08b67492175ca82899105af9896278025e929ded99e56c702',
            },
        ),
        'ROBOT': (
            'tier0-robot-vstd-test-namespace-admission-regressions-4156596258c1',
            'review-decl-namespace-admission-regressions-robot-matrix-v10',
            'sha256:b91984b16e5db43984c6c7b1876966bad1f67fb340e36b985781a1ed70e8035c',
            {
                'tests/test_namespace_consequence_graph.py': 'sha256:2742e6dbbfcb4a4f62e62b2507550a60a855ad261ff76f04daf5d392db8ff095',
                'tests/test_package_contract_profiles.py': 'sha256:413da6e19bc3fcd08b67492175ca82899105af9896278025e929ded99e56c702',
            },
        ),
    },
    'vstd-test-polish-regressions': {
        'ASSET': (
            'tier0-asset-vstd-test-polish-regressions-9ed5fd2f74c3',
            'review-decl-polish-regressions-asset-v2',
            'sha256:311ce5f8adeb907c7b568908296079ea380b4c2d299c36c314a68c0063585dd2',
            {
                'tests/test_package_polish.py': 'sha256:8b1d8022c4e1f566c7c6139bed9b24885cf738a93360cba211d06cc07d75a3eb',
                'tests/test_package_semantic_review_polish.py': 'sha256:8e714eb978e93968e961982c652773c287d4b4bb94d9578ed54a12d39d22dd96',
            },
        ),
        'FINBOT': (
            'tier0-finbot-vstd-test-polish-regressions-7198641e23b6',
            'review-decl-polish-regressions-finbot',
            'sha256:fc371bdaec201ed13dc312952a18fd8cdc317c0ae1a35a9863633652264619c1',
            {
                'tests/test_package_semantic_review_polish.py': 'sha256:8e714eb978e93968e961982c652773c287d4b4bb94d9578ed54a12d39d22dd96',
                'tests/test_package_semantic_review_self_polish.py': 'sha256:ee6c1b2d6c7a7090a519ee2fc431957b8f4b73f7abadf735bb9f52a13d317e44',
            },
        ),
        'LEDGER': (
            'tier0-ledger-vstd-test-polish-regressions-29ff5689d59e',
            'review-decl-polish-regressions-ledger',
            'sha256:1d4407f55d84f78343b179a18a445ef949cb6c0773c0fab2bfa4d7fb1bf1fc14',
            {
                'tests/test_polish_invocation_ledger.py': 'sha256:e5ec3cf1eebc99bd147a7d68e1068fa97d1e67ba4a5e9bf0567830da3d3cae90',
            },
        ),
        'MARKET': (
            'tier0-market-vstd-test-polish-regressions-67847d0cce15',
            'review-decl-polish-regressions-market-v2',
            'sha256:ff90e08c6e116189fe3a534a14a8e1ef79915feefbcb106018c85062a03e4568',
            {
                'tests/test_package_polish.py': 'sha256:8b1d8022c4e1f566c7c6139bed9b24885cf738a93360cba211d06cc07d75a3eb',
                'tests/test_package_semantic_review_polish.py': 'sha256:8e714eb978e93968e961982c652773c287d4b4bb94d9578ed54a12d39d22dd96',
            },
        ),
        'ROBOT': (
            'tier0-robot-vstd-test-polish-regressions-e1fd66aae0b6',
            'review-decl-polish-regressions-robot',
            'sha256:d78372eae9413c3e45ae31c5bbc9a43a560a333d31bbb31eac0b6958111e916b',
            {
                'tests/test_package_semantic_review_polish.py': 'sha256:8e714eb978e93968e961982c652773c287d4b4bb94d9578ed54a12d39d22dd96',
                'tests/test_package_semantic_review_self_polish.py': 'sha256:ee6c1b2d6c7a7090a519ee2fc431957b8f4b73f7abadf735bb9f52a13d317e44',
            },
        ),
    },
    'vstd-test-runtime-execution-regressions': {
        'ASSET': (
            'tier0-asset-vstd-test-runtime-execution-regressions-959c03c24b72',
            'review-decl-runtime-execution-regressions-asset',
            'sha256:2f5fefd316e37ff6e423f4017ca01f8ee04646efd14b966390c84c9b36b5bc73',
            {'tests/test_package_asset_execution.py': 'sha256:a6656328503ab1ebbcd7973fd455edcda60b3e436617f2aebdfd41a57fe22451'},
        ),
        'LEDGER': (
            'tier0-ledger-vstd-test-runtime-execution-regressions-65df5c7962d7',
            'review-decl-runtime-execution-regressions-ledger-commissioned-v2',
            'sha256:94e136a034846462326566dce96f0d5f405e5c2168cd8083d33b189c834b57c1',
            {
                'tests/test_package_ledger_execution.py': 'sha256:61251d4490e5c115a5e7728159a23b50aa63bf7e209fa1f3843109503cebe53b',
            },
        ),
    },
}

PENDING_REFUTATION_AUDIT_OBJECT_IDS: tuple[str, ...] = ('vstd-agency-surface-crosswalk-assets', 'vstd-test-owner-source-review-corpus', 'vstd-test-namespace-admission-regressions', 'vstd-test-polish-regressions')

CLAIM_BOUNDARY = (
    "Exact-current-source Tier-0 applicability and declaration review for the "
    "audited source ownership partitions only. It does not establish "
    "mechanism execution or semantic truth, Tier-1-plus conformance, physical "
    "confinement, real-money authority or effects, publication, release, or deployment."
)


def _source_denominator(spec: SemanticOwnershipSpec) -> str:
    """Keep declarations readable and bounded while evidence retains every path."""
    joined = ", ".join(spec.owned_paths)
    if len(joined) <= MAX_INLINE_SOURCE_DENOMINATOR_CHARS:
        return joined
    digest = hashlib.sha256("\n".join(spec.owned_paths).encode("utf-8")).hexdigest()
    return (
        str(len(spec.owned_paths))
        + " exact paths bound by sha256:"
        + digest
        + "; the complete current path/digest denominator is carried by evidence"
    )


def _operands_text(spec: SemanticOwnershipSpec) -> str:
    return ", ".join(
        name + "=" + ",".join(targets) for name, targets in spec.operands
    ) or "none"


_AGENCY_CROSSWALK_OBJECT_ID = "vstd-agency-surface-crosswalk-assets"


def _declaration_basis_digest(spec: SemanticOwnershipSpec) -> str:
    """Bind the complete declaration basis for compact repeated field text."""
    payload = "\0".join(
        (
            spec.object_id,
            spec.representation_role,
            spec.necessity_reason,
            spec.consequence_boundary,
            "\n".join(spec.owned_paths),
            "\n".join(
                name + "=" + ",".join(targets) for name, targets in spec.operands
            ),
        )
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _declaration_basis(spec: SemanticOwnershipSpec) -> str:
    """Return an exact compact pointer to the complete declaration basis.

    The object row retains the full source role, necessity, consequence boundary,
    operands, and owned paths once. Repeating that prose in every declaration
    field made the expanded semantic graph exceed its bounded transport. The
    digest binds every one of those fields without dropping an answer.
    """
    return (
        spec.object_id
        + " declaration basis "
        + _declaration_basis_digest(spec)
        + " binds exact source "
        + _source_denominator(spec)
        + "; source role, necessity, consequence boundary, operands, and path set "
        "are hash-bound; declaration text alone establishes no execution truth."
    )


def _basis(spec: SemanticOwnershipSpec) -> str:
    """Return the readable source and semantic basis for classification reasons."""
    return (
        spec.object_id
        + " owns "
        + spec.representation_role
        + " Exact current source-byte denominator: "
        + _source_denominator(spec)
        + ". Fixed operands: "
        + _operands_text(spec)
        + ". Necessity: "
        + spec.necessity_reason
        + " Consequence boundary: "
        + spec.consequence_boundary
    )


def _profile(spec: SemanticOwnershipSpec) -> _shared._Profile:
    """Build readable contract vocabulary without asserting source behavior."""
    if spec.object_id == _AGENCY_CROSSWALK_OBJECT_ID:
        # This one crosswalk deliberately retains all twelve review roles.  Keep
        # each required declaration explicit but avoid repeating its long source
        # rationale 145 times in the expanded semantic manifest.
        return _shared._Profile(
            name="vstd-agency-surface-crosswalk-assets",
            scope="Exact AGENCY_SURFACE.md crosswalk; every selected obligation applies.",
            mechanism="Static route table and retained-child join; no execution.",
            participants="Only source-named roles; external identity is not established.",
            inputs="Exact owned source bytes and source-named operands only.",
            authority="No human, legal, physical, financial, or release authority.",
            states="Only source-recorded states; unobserved states remain UNKNOWN.",
            ordering="Only source-recorded route and child-certificate ordering.",
            commands="No command or downstream effect is established by this review.",
            targets="Only source-named values, records, and conditional endpoints.",
            effect_domains="No physical or real-money effect domain is established.",
            effects="Applicability retains obligations; it proves no effect occurred.",
            commit="No external commit or publication boundary is established.",
            retry="No retry, replay, or idempotency guarantee is inferred.",
            timing="No liveness, latency, or physical-clock guarantee is inferred.",
            limits="Only limits written in the exact owned source apply.",
            observations="Source records are not promoted to external-world truth.",
            units="Only source-named units; no conversion is inferred.",
            failure="Invalid, partial, stale, or contradictory input remains UNKNOWN.",
            recovery="Only a fresh bounded review; no rollback or repair is invented.",
            boundary=(
                "Identity, authority, physical safety, real-money effects, and subject "
                "instantiation remain NOT_ESTABLISHED."
            ),
        )
    name = spec.object_id + " (" + spec.representation_role + ")"
    sources = _source_denominator(spec)
    return _shared._Profile(
        name=name,
        scope=(
            name
            + " is reviewed only as the path-owned source role declared by the "
            "audited partition. Its exact source denominator is "
            + sources
            + "."
        ),
        mechanism=(
            name
            + " is represented by current bytes at "
            + sources
            + "; the review binds those bytes but does not execute or validate them."
        ),
        participants=(
            name
            + " represents the direct caller, the path owner, and only participants "
            "explicitly named by those sources; no external identity is inferred."
        ),
        inputs=(
            name
            + " accepts only its exact current source bytes and the bounded values "
            "those sources explicitly admit; undeclared external state is not input."
        ),
        authority=(
            name
            + " has only caller invocation and source-declared authority. Ownership "
            "review grants no human, legal, physical, financial, or release authority."
        ),
        states=(
            name
            + " includes only states explicitly represented by the owned sources; "
            "unobserved runtime or external states remain UNKNOWN."
        ),
        ordering=(
            name
            + " uses only order explicitly represented by its source-defined calls, "
            "records, or dependencies; no global temporal order is inferred."
        ),
        commands=(
            name
            + " can submit only calls, callbacks, decisions, or records implemented "
            "by its owned sources; downstream effects require separate evidence."
        ),
        targets=(
            name
            + " is limited to in-process values and any files, processes, or endpoints "
            "explicitly selected by its owned sources."
        ),
        effect_domains=(
            name
            + " is bounded to declared software effects. No physical or real-money "
            "effect domain is inferred from source ownership."
        ),
        effects=(
            name
            + " may have only effects explicitly implemented by the exact owned bytes; "
            "this Tier-0 review performs none of those effects."
        ),
        commit=(
            name
            + " commits only at a source-defined successful return or publication "
            "boundary; ambiguous completion remains UNKNOWN."
        ),
        retry=(
            name
            + " has no inferred retry or idempotency guarantee. A repeat is a fresh "
            "source-bound invocation unless the owned source says otherwise."
        ),
        timing=(
            name
            + " has only timestamps, ordering, or timeouts explicitly represented by "
            "the owned source; no liveness or physical-clock guarantee is inferred."
        ),
        limits=(
            name
            + " is bounded by limits explicit in its exact source and declared role. "
            "Missing limits are not invented by this review."
        ),
        observations=(
            name
            + " exposes only source-defined return values, records, or diagnostics; "
            "they are not promoted to semantic or external-world truth."
        ),
        units=(
            name
            + " retains the bytes, counts, identifiers, times, quantities, and units "
            "explicitly named by its source; no unit conversion is inferred."
        ),
        failure=(
            name
            + " treats invalid, unavailable, contradictory, partial, or stale inputs "
            "as refusal or UNKNOWN rather than silently inferring success."
        ),
        recovery=(
            name
            + " recovers only through a fresh bounded invocation or an explicit "
            "source-defined recovery path; no rollback or repair is invented."
        ),
        boundary=spec.consequence_boundary,
    )


def _asset(profile: _shared._Profile) -> dict[str, dict[str, str]]:
    """Declare resource claims without turning them into title or backing."""
    return {
        "ASSET-0.1-identity-and-quantity": {
            "identity": profile.targets,
            "rights": profile.authority,
            "units": profile.units,
            "precision": profile.limits,
        },
        "ASSET-0.2-issuance-and-redemption": {
            "issuance_authority": profile.authority,
            "supply_changes": profile.effects,
            "redemption": profile.recovery,
            "backing_claims": profile.boundary,
        },
        "ASSET-0.3-custody-and-encumbrance": {
            "custody": profile.states,
            "control": profile.commands,
            "encumbrances": profile.failure,
            "reconciliation": profile.observations,
        },
    }


def _finbot(profile: _shared._Profile) -> dict[str, dict[str, str]]:
    """Declare the typed financial-decision boundary without inventing authority."""
    return {
        "FINBOT-0.1-agent-and-financial-authority": {
            "agent": profile.participants,
            "harness": profile.mechanism,
            "decision_scope": profile.scope,
            "financial_authority": profile.authority,
        },
        "FINBOT-0.2-financial-exposure-and-dependencies": {
            "assets_and_parties": profile.targets,
            "financial_dependencies": profile.inputs,
            "real_world_paths": profile.boundary,
            "exposure_limits": profile.limits,
        },
        "FINBOT-0.3-decisions-effects-and-recovery": {
            "decision_effect_evidence": profile.observations,
            "limit_enforcement": profile.limits,
            "intervention": profile.commands,
            "reconciliation_and_recovery": profile.recovery,
        },
    }


_DECLARATION_BUILDERS = dict(_shared._DECLARATION_BUILDERS)
_DECLARATION_BUILDERS["ASSET"] = _asset
_DECLARATION_BUILDERS["FINBOT"] = _finbot


def _applicable(spec: SemanticOwnershipSpec) -> tuple[str, ...]:
    declared = {spec.primary_kind, *spec.specializations}
    declared.update(
        decision.kind
        for decision in spec.root_role_decisions
        if decision.status == "APPLIES"
    )
    declared.update(
        kind
        for object_id, kind, _reason in (
            *SOURCE_AUDITED_APPLICABILITY_BASIS,
            *OBLIGATION_RETENTION_APPLICABILITY_BASIS,
        )
        if object_id == spec.object_id
    )
    return tuple(kind for kind in REVIEW_KINDS if kind in declared)


_SPECS = {spec.object_id: spec for spec in PARTITION_SPECS}
_ADDITIONAL_APPLICABILITY: dict[tuple[str, str], str] = {}
for _object_id, _kind, _applicability_reason in (
    *SOURCE_AUDITED_APPLICABILITY_BASIS,
    *OBLIGATION_RETENTION_APPLICABILITY_BASIS,
):
    if _object_id not in _SPECS or _kind not in REVIEW_KINDS:
        raise AssertionError(
            "source-audited applicability target differs: "
            + _object_id
            + " "
            + _kind
        )
    if _kind in {
        _SPECS[_object_id].primary_kind,
        *_SPECS[_object_id].specializations,
    }:
        raise AssertionError(
            "source-audited applicability duplicates a declared label: "
            + _object_id
            + " "
            + _kind
        )
    if (
        (_object_id, _kind) in _ADDITIONAL_APPLICABILITY
        or not _applicability_reason.strip()
        or _object_id not in _applicability_reason
        or _kind not in _applicability_reason
    ):
        raise AssertionError(
            "source-audited applicability basis differs: "
            + _object_id
            + " "
            + _kind
        )
    _ADDITIONAL_APPLICABILITY[(_object_id, _kind)] = _applicability_reason

_DECLARED_DELEGATED_APPLICABILITY = {
    ("vstd-accelerator-profile-registry", kind): (
        "vstd-accelerator-profile-registry applies as "
        + kind
        + " because its exact owned source accepts caller-supplied profile objects "
        "and performs overridable self.register and cls(...) dispatch; that unsealed "
        "runtime boundary is not established to exclude "
        + kind
        + " behavior. This retains the obligation without asserting occurrence, "
        "authority, physical or financial effect, publication, or release."
    )
    for kind in REVIEW_KINDS
}

_UNCHECKED_EXTERNAL_CALLABLES: dict[tuple[str, str], str] = {}
for _object_id, _kind, _callable_reason in UNCHECKED_EXTERNAL_CALLABLE_BASIS:
    if (
        _object_id not in _SPECS
        or _kind not in REVIEW_KINDS
        or (_object_id, _kind) in _UNCHECKED_EXTERNAL_CALLABLES
        or not _callable_reason.strip()
    ):
        raise AssertionError(
            "unchecked external callable basis differs: "
            + _object_id
            + " "
            + _kind
        )
    _UNCHECKED_EXTERNAL_CALLABLES[(_object_id, _kind)] = _callable_reason

_EXPOSED_EFFECT_ROUTES: dict[tuple[str, str], str] = {}
for _object_id, _kind, _route_reason in EXPOSED_EFFECT_ROUTE_BASIS:
    if (
        _object_id not in _SPECS
        or _kind not in REVIEW_KINDS
        or (_object_id, _kind) in _EXPOSED_EFFECT_ROUTES
        or not _route_reason.strip()
    ):
        raise AssertionError(
            "exposed effect route basis differs: " + _object_id + " " + _kind
        )
    _EXPOSED_EFFECT_ROUTES[(_object_id, _kind)] = _route_reason


_SOURCE_UNRESOLVED_BASIS = {
    ("vstd-test-runtime-execution-regressions", "ASSET"): (
        "The owned selected-subject regression constructs and checks a retained TOKEN "
        "capability with an explicit permitted-invocation count and a time threshold "
        "expressed in microseconds. It replays that local fixture through separate "
        "execution code and requires authority to remain NOT_ESTABLISHED. The fixture "
        "defeats a literal absence of quantified claims. Owner-level ASSET issuance, "
        "redemption, custody, encumbrance, backing and external effect remain unestablished."
    ),
    ('vstd-test-runtime-execution-regressions', "LEDGER"): 'Selected tests invoke the local ledger worker and rely on committed receipts, issuance ordering, duplicate suppression, correction refusal and recovery observations. The record implementation is delegated; whether these test mechanisms establish a complete owner-level LEDGER role remains unreviewed. No external financial authority, authenticated history or general recovery guarantee is established.',
    ("vstd-test-governance-authority-regressions", "LEDGER"): (
        "Selected tests invoke an in-memory policy-enforcement ledger and "
        "examine ordered decision receipts, chain integrity and tampering. "
        "Other tests construct and replay AssuranceLedger events. Those "
        "relied-on record mechanisms defeat a categorical absence refutation. "
        "The complete LEDGER accounting, correction and authority contract "
        "and any external or financial effect remain UNKNOWN."
    ),
    ("vstd-test-artifact-evidence-regressions", "LEDGER"): (
        "Selected finite-issuance tests use a temporary local SQLite issuance "
        "ledger, check an exact commit, query stored entries and refuse "
        "duplicate invocation. Those relied-on record mechanisms defeat a "
        "categorical absence refutation. The complete LEDGER accounting, "
        "correction and authority contract and any external or financial "
        "effect remain UNKNOWN."
    ),
    ("vstd-test-namespace-admission-regressions", "ASSET"): (
        "Selected tests exercise token quantity, custody and encumbrance claim "
        "boundaries, including unresolved or partial results. Their relationship "
        "to a complete owner-level ASSET role remains unreviewed; actual asset "
        "ownership, issuance and custody are not established."
    ),
    ("vstd-test-namespace-admission-regressions", "ROBOT"): (
        "Selected tests exercise robot declarations, consequence graphs and "
        "unresolved robot-field boundaries. Their relationship to a complete "
        "owner-level ROBOT role remains unreviewed; physical operation and "
        "simulation-to-real transfer are not established."
    ),
    ("vstd-test-namespace-admission-regressions", "FINBOT"): (
        "Selected tests exercise synthetic financial-agent evidence and refusal "
        "of forged authority. Their relationship to a complete owner-level FINBOT "
        "role remains unreviewed; actual financial authority and transactions "
        "are not established."
    ),
    ("vstd-test-namespace-admission-regressions", "LEDGER"): (
        "Selected test sources inspect finite-record ledger commit and replay, "
        "and exercise prepared and committed temporary journal recovery. "
        "This defeats a categorical no-ledger-mechanism refutation. Whether "
        "the complete test owner has an authoritative LEDGER role remains "
        "unreviewed; financial balances and external authority are not established."
    ),
    ("vstd-test-namespace-admission-regressions", "MARKET"): (
        "Selected test sources construct synthetic order, matching and settlement "
        "traces and invoke selected market evidence and replay checks. This defeats "
        "a categorical absence claim for that reviewed dependency. Whether the "
        "complete test owner has a MARKET role remains unreviewed; real trades "
        "and financial authority are not established."
    ),
    ("vstd-test-polish-regressions", "ASSET"): (
        "Selected tests examine asset-role findings, residual routes and "
        "synthetic declarations. The complete resource, custody and backing "
        "boundary of the owned tests and delegated calls remains unestablished."
    ),
    ("vstd-test-polish-regressions", "MARKET"): (
        "Selected tests use market-labeled report subjects and replayed "
        "coverage findings. Participant orders, matching and settlement "
        "authority across the complete owned scope remain unestablished."
    ),
    ("vstd-test-polish-regressions", "ROBOT"): (
        "Selected tests exercise physical-role classification and refutation "
        "using controlled records. The complete agent-to-actuator relation "
        "and physical authority of delegated calls remain unestablished."
    ),
    ("vstd-test-polish-regressions", "FINBOT"): (
        "Selected tests preserve financial-kind decisions and compare exact "
        "verification responses. An agent's financial decision and effect "
        "boundary across the complete owned scope remains unestablished."
    ),
    ("vstd-test-polish-regressions", "LEDGER"): (
        "The test collection provisions a local invocation-consumption record "
        "and directly checks ordered commits, uniqueness, exact replay, "
        "policy-epoch fencing and read-only recovery. It also exercises a "
        "precommitment fork and derived challenge state. This defeats a "
        "categorical absence refutation. The complete LEDGER accounting and "
        "correction contract, external authority and any financial effect "
        "remain unestablished."
    ),
}


def _protected_from_refutation(object_id: str, kind: str) -> bool:
    return (object_id, kind) in _UNCHECKED_EXTERNAL_CALLABLES or (
        object_id,
        kind,
    ) in _EXPOSED_EFFECT_ROUTES or (object_id, kind) in _SOURCE_UNRESOLVED_BASIS

# These clauses state the defining mechanism or effect whose absence was
# checked for each literally assigned cell.  They are not used to select a
# status; selection comes only from REFUTED_KINDS_BY_OBJECT above.
_KIND_SPECIFIC_ABSENCE = {
    "LEDGER": (
        "the owned bytes implement no relied-on authoritative ordered record with "
        "posting, reconciliation, correction-history, or duplicate-application semantics"
    ),
    "TRANSACTION": (
        "the owned bytes implement no consequential state transition with a defined "
        "precondition, authority, atomicity or partial-failure boundary, retry or "
        "compensation rule, and finality point"
    ),
    "ASSET": (
        "the owned bytes represent no resource or claim requiring quantity and units, "
        "issuance or redemption, custody, encumbrance, or actual-backing semantics"
    ),
    "MARKET": (
        "the owned bytes implement no participant order lifecycle, matching or allocation "
        "rule, access control, manipulation control, or settlement dependency"
    ),
    "MEASUREMENT": (
        "the owned bytes acquire or compute no phenomenon-bound quantity requiring units, "
        "timestamps, uncertainty, calibration, or missing-observation semantics"
    ),
    "SENSOR": (
        "the owned bytes implement no observation boundary that acquires a runtime, "
        "environmental, or external phenomenon for downstream use"
    ),
    "CONTROLLER": (
        "the owned bytes implement no feedback, scheduling, or decision mechanism that "
        "controls an actuator under an operating envelope, timing rule, interlock, or "
        "safe-failure rule"
    ),
    "ACTUATOR": (
        "the owned bytes submit no command, callback, write, process, network request, or "
        "other bounded effect outside pure representation or computation"
    ),
    "PROTOCOL": (
        "the owned bytes define no participant or message state machine requiring ordering, "
        "replay resistance, failure assumptions, safety, or liveness"
    ),
    "POLICY": (
        "the owned bytes define no normative rule precedence, decision authority, exception, "
        "or enforcement point"
    ),
    "ROBOT": (
        "the owned bytes instantiate no AGENT in a HARNESS whose CONTROLLER commands "
        "real-world ACTUATORs, including through a simulation-to-real boundary"
    ),
    "FINBOT": (
        "the owned bytes instantiate no agent authorized to make or execute consequential "
        "real-money decisions; financial-like records and fixtures confer no such authority"
    ),
}


def _refutation_reason(spec: SemanticOwnershipSpec, kind: str) -> str:
    """Bind one literal refutation to its exact audited source and semantics."""
    try:
        absence = _KIND_SPECIFIC_ABSENCE[kind]
    except KeyError as exc:
        raise AssertionError("missing kind-specific refutation clause: " + kind) from exc
    return (
        spec.object_id
        + " is explicitly DOES_NOT_APPLY for "
        + kind
        + " after a current-source audit. Exact owned source denominator: "
        + _source_denominator(spec)
        + ". Representation boundary: "
        + spec.representation_role
        + " Necessity boundary: "
        + spec.necessity_reason
        + " Consequence boundary: "
        + spec.consequence_boundary
        + " Kind-specific defining-mechanism refutation: "
        + absence
        + ". Fixed operands: "
        + _operands_text(spec)
        + "."
    )


def _expand_literal_refutations(
    assignments: tuple[tuple[str, tuple[str, ...]], ...],
) -> tuple[tuple[str, str, str], ...]:
    """Expand only authored object/kind names; never derive an applicability complement."""
    result: list[tuple[str, str, str]] = []
    seen_objects: set[str] = set()
    for assignment in assignments:
        if (
            type(assignment) is not tuple
            or len(assignment) != 2
            or type(assignment[0]) is not str
            or type(assignment[1]) is not tuple
        ):
            raise AssertionError(
                "refutation assignment must be an (object_id, kinds) tuple"
            )
        object_id, kinds = assignment
        if object_id not in _SPECS:
            raise AssertionError(
                "refutation object is not a partition object: " + object_id
            )
        if object_id in seen_objects:
            raise AssertionError("duplicate refutation object: " + object_id)
        seen_objects.add(object_id)
        if any(type(kind) is not str for kind in kinds) or len(kinds) != len(set(kinds)):
            raise AssertionError("invalid refutation kinds for: " + object_id)
        spec = _SPECS[object_id]
        for kind in kinds:
            if kind not in REVIEW_KINDS:
                raise AssertionError("refutation kind is not a review kind: " + kind)
            if _protected_from_refutation(object_id, kind):
                raise AssertionError(
                    "explicit non-refutation source basis cannot be refuted: "
                    + object_id
                    + " "
                    + kind
                )
            if kind in _applicable(spec):
                raise AssertionError(
                    "refutation overlaps an applicable label: " + object_id + " " + kind
                )
            result.append((object_id, kind, _refutation_reason(spec, kind)))
    return tuple(result)


REFUTATION_BASIS = _expand_literal_refutations(REFUTED_KINDS_BY_OBJECT)
_REVIEWS = {
    spec.object_id: _shared._review(
        spec.primary_kind,
        spec.owned_paths,
        _applicable(spec),
        _profile(spec),
    )
    for spec in PARTITION_SPECS
}


def _validated_refutations(
    entries: tuple[tuple[str, str, str], ...],
) -> dict[tuple[str, str], str]:
    """Check literal refutations without deriving any refutation from labels."""
    result: dict[tuple[str, str], str] = {}
    for entry in entries:
        if type(entry) is not tuple or len(entry) != 3 or any(
            type(item) is not str for item in entry
        ):
            raise AssertionError(
                "refutation entry must be an (object_id, kind, reason) triple"
            )
        object_id, kind, reason = entry
        if object_id not in _SPECS:
            raise AssertionError(
                "refutation object is not a partition object: " + object_id
            )
        if kind not in REVIEW_KINDS:
            raise AssertionError("refutation kind is not a review kind: " + kind)
        if _protected_from_refutation(object_id, kind):
            raise AssertionError(
                "explicit non-refutation source basis cannot be refuted: "
                + object_id
                + " "
                + kind
            )
        if kind in _REVIEWS[object_id].applicable:
            raise AssertionError(
                "refutation overlaps an applicable label: " + object_id + " " + kind
            )
        if (object_id, kind) in result:
            raise AssertionError("duplicate refutation: " + object_id + " " + kind)
        if reason != _refutation_reason(_SPECS[object_id], kind):
            raise AssertionError(
                "refutation reason is not the exact source-audited reason: "
                + object_id
                + " "
                + kind
            )
        result[(object_id, kind)] = reason
    return result


_REFUTATIONS = _validated_refutations(REFUTATION_BASIS)


def _status(
    spec: SemanticOwnershipSpec,
    review: _shared._Review,
    kind: str,
) -> str:
    """Return only an explicit label or a literal refutation; omission stays UNRESOLVED."""
    if kind in review.applicable:
        return "APPLIES"
    if (spec.object_id, kind) in _REFUTATIONS:
        return "DOES_NOT_APPLY"
    return "UNRESOLVED"


def _unresolved_text(object_id: str, kind: str) -> str:
    source_basis = _SOURCE_UNRESOLVED_BASIS.get((object_id, kind))
    if source_basis is not None:
        return object_id + " leaves " + kind + " UNRESOLVED: " + source_basis
    external_callable = _UNCHECKED_EXTERNAL_CALLABLES.get((object_id, kind))
    if external_callable is not None:
        return (
            object_id
            + " leaves "
            + kind
            + " UNRESOLVED: "
            + external_callable
            + " Intended lookup, digest, or cancellation use does not establish "
            "that a caller-controlled implementation is effect-free."
        )
    exposed_route = _EXPOSED_EFFECT_ROUTES.get((object_id, kind))
    if exposed_route is not None:
        return (
            object_id
            + " leaves "
            + kind
            + " UNRESOLVED: "
            + exposed_route
            + " Direct-call absence in the export owner cannot substitute for a "
            "graph-level decision about consequences reachable through that public route."
        )
    return (
        object_id
        + " leaves "
        + kind
        + " UNRESOLVED: no literal per-object refutation basis is authored, and "
        "omission from the applicable labels is not a refutation."
    )


_TEST_OWNER_ROLE_REASONS = {('vstd-test-namespace-admission-regressions', 'ACTUATOR'): 'vstd-test-namespace-admission-regressions applies '
                                                            'as ACTUATOR. Selected fixture operations cause '
                                                            'temporary manifest changes and expose selected '
                                                            'write status and failure responses; delegated '
                                                            'production and external effects remain UNKNOWN.',
 ('vstd-test-namespace-admission-regressions', 'CONTROLLER'): 'vstd-test-namespace-admission-regressions '
                                                              'applies as CONTROLLER. Selected tests exercise '
                                                              'bounded diagnostic and publication decisions '
                                                              'using selected feedback, including stale-input '
                                                              'refusal; complete control-loop, timing, '
                                                              'arbitration and intervention behavior remain '
                                                              'UNKNOWN.',
 ('vstd-test-namespace-admission-regressions', 'MEASUREMENT'): 'vstd-test-namespace-admission-regressions '
                                                               'applies as MEASUREMENT. Selected tests inspect '
                                                               'parent-visible worker results and fixture '
                                                               'records; unobserved child internals and '
                                                               'external state remain UNKNOWN.',
 ('vstd-test-namespace-admission-regressions', 'POLICY'): 'vstd-test-namespace-admission-regressions applies '
                                                          'as POLICY. Selected fixtures test owner-decision '
                                                          'inputs, missing selection and stale-plan refusal; '
                                                          'complete defaults, enforcement and real operator '
                                                          'authority remain UNKNOWN.',
 ('vstd-test-namespace-admission-regressions', 'PROTOCOL'): 'vstd-test-namespace-admission-regressions applies '
                                                            'as PROTOCOL. Selected fixtures exchange worker '
                                                            'requests and responses and check specific schema, '
                                                            'binding and interruption cases; complete '
                                                            'compatibility, ordering and production failure '
                                                            'behavior remain UNKNOWN.',
 ('vstd-test-namespace-admission-regressions', 'SENSOR'): 'vstd-test-namespace-admission-regressions applies '
                                                          'as SENSOR. Selected tests acquire parent-visible '
                                                          'worker and fixture results and exercise selected '
                                                          'output-limit and fault controls; full range, '
                                                          'latency and other acquisition paths remain UNKNOWN.',
 ('vstd-test-namespace-admission-regressions', 'TRANSACTION'): 'vstd-test-namespace-admission-regressions '
                                                               'applies as TRANSACTION. Selected fixture tests '
                                                               'exercise manifest publication, repeat behavior '
                                                               'and interrupted recovery; their general '
                                                               'finality, duplicate handling and production '
                                                               'behavior remain UNKNOWN.',
 ('vstd-test-polish-regressions', 'ACTUATOR'): 'vstd-test-polish-regressions (Tier progression, package '
                                               'polish, self-polish, capacity, authority, and replay '
                                               'regression mechanisms.) applies as ACTUATOR. The selected '
                                               'tests connect fixture commands to inspectable local effects: '
                                               'file and repository changes, report output, and commits to a '
                                               'selected temporary issuance database. They assert returned '
                                               'status and selected postconditions, rather than treating '
                                               'command dispatch alone as effect completion. This is a local '
                                               'computational test boundary; actual physical actuation, remote '
                                               'publication and unobserved delegated effects are not '
                                               'established.',
 ('vstd-test-polish-regressions', 'CONTROLLER'): 'vstd-test-polish-regressions (Tier progression, package '
                                                 'polish, self-polish, capacity, authority, and replay '
                                                 'regression mechanisms.) applies as CONTROLLER. The selected '
                                                 'source orchestrates fixture setup, bounded invocations, '
                                                 'injected interventions and comparisons of returned status or '
                                                 'recorded calls. Named tests block downstream assessment '
                                                 'after a failed prerequisite and inspect state after a local '
                                                 'operation. This supports the reviewed software test-control '
                                                 'role; a uniform autonomous feedback loop, general timing '
                                                 'guarantee and external intervention authority are not '
                                                 'established.',
 ('vstd-test-polish-regressions', 'MEASUREMENT'): 'vstd-test-polish-regressions (Tier progression, package '
                                                  'polish, self-polish, capacity, authority, and replay '
                                                  'regression mechanisms.) applies as MEASUREMENT. The '
                                                  'selected tests inspect computational status, reason, count, '
                                                  'digest, membership and local-state results, while '
                                                  'distinguishing a demonstrated contradiction from missing '
                                                  'observation. Test definitions and synthetic child records '
                                                  'are not observed executions; report-integrity success can '
                                                  'coexist with project UNKNOWN. The applicable measurement '
                                                  'boundary is the selected computational fixture, not '
                                                  'unobserved child or external-world truth.',
 ('vstd-test-polish-regressions', 'POLICY'): 'vstd-test-polish-regressions (Tier progression, package polish, '
                                             'self-polish, capacity, authority, and replay regression '
                                             'mechanisms.) applies as POLICY. The selected tests define and '
                                             'exercise explicit input, scope, authority, capacity and '
                                             'failure-precedence rules. Independently selected digests or '
                                             'contracts, signature fixtures, ledger-domain checks and guarded '
                                             'downstream calls determine the expected local result. Those '
                                             'finite rules support this policy role; they confer no real '
                                             'operator, financial or release authority, and do not close every '
                                             'ambient input.',
 ('vstd-test-polish-regressions', 'PROTOCOL'): 'vstd-test-polish-regressions (Tier progression, package '
                                               'polish, self-polish, capacity, authority, and replay '
                                               'regression mechanisms.) applies as PROTOCOL. The selected '
                                               'source constructs requests, contract bytes, retained reports '
                                               'and command-line invocations and checks their exact '
                                               'compatibility, ordering and refusal results. Some boundaries '
                                               'are in-process calls or synthetic child transports; others '
                                               'invoke local processes. This supports a selected '
                                               'request-and-evidence protocol role without asserting remote '
                                               'participants, a uniform cross-process exchange, or successful '
                                               'execution of every declared path.',
 ('vstd-test-polish-regressions', 'SENSOR'): 'vstd-test-polish-regressions (Tier progression, package polish, '
                                             'self-polish, capacity, authority, and replay regression '
                                             'mechanisms.) applies as SENSOR. The selected tests acquire '
                                             'digital observations from selected source and fixture files, '
                                             'returned records and local process or database interfaces, and '
                                             'exercise missing, altered or exhausted observation paths. '
                                             'Synthetic observations remain distinguishable from actual '
                                             'acquisition. This supports the bounded digital-observation role; '
                                             'sensor calibration, measured latency, physical range, complete '
                                             'environmental isolation and external truth remain unestablished.',
 ('vstd-test-polish-regressions', 'TRANSACTION'): 'vstd-test-polish-regressions (Tier progression, package '
                                                  'polish, self-polish, capacity, authority, and replay '
                                                  'regression mechanisms.) applies as TRANSACTION. The '
                                                  'selected source performs local fixture changes and directly '
                                                  'tests an exact invocation commit, duplicate refusal, '
                                                  'policy-epoch fencing and read-only recovery in a temporary '
                                                  'issuance ledger. It also tests local file output and '
                                                  'selected interruption or capacity failures. These distinct '
                                                  'effect and recovery boundaries justify retaining '
                                                  'transaction obligations; ordinary returns, preparation '
                                                  'success and integrity success are not commits, and general '
                                                  'rollback or external finality is not established.'}


def _reason(
    spec: SemanticOwnershipSpec,
    review: _shared._Review,
    kind: str,
) -> str:
    status = _status(spec, review, kind)
    if status == "APPLIES":
        if (spec.object_id, kind) in _TEST_OWNER_ROLE_REASONS:
            decision = _TEST_OWNER_ROLE_REASONS[(spec.object_id, kind)]
        elif (spec.object_id, kind) in _DECLARED_DELEGATED_APPLICABILITY:
            decision = _DECLARED_DELEGATED_APPLICABILITY[(spec.object_id, kind)]
        elif (spec.object_id, kind) in _ADDITIONAL_APPLICABILITY:
            decision = _ADDITIONAL_APPLICABILITY[(spec.object_id, kind)]
        elif kind == "ASSET":
            decision = (
                review.profile.name
                + " applies as ASSET. Its represented resource identity, quantity, "
                "rights, custody, backing, and reconciliation boundaries would be hidden "
                "by a generic object label."
            )
        else:
            decision = _shared._reason(review.profile, kind, True)
    elif status == "DOES_NOT_APPLY":
        # The literal refutation already states the owner, denominator, role,
        # necessity, consequence boundary and fixed operands of the audited basis;
        # appending the basis again would only duplicate that text in every cell.
        return _REFUTATIONS[(spec.object_id, kind)]
    else:
        decision = _unresolved_text(spec.object_id, kind)
    return decision + " Audited semantic basis: " + _basis(spec)


# These applicability cells retain declaration obligations at open or static
# boundaries.  Their exact reasons expressly withhold subject instantiation,
# external mechanism, or real physical/financial effect, so they cannot serve
# as structural role evidence in the consequence graph.
_OBLIGATION_RETENTION_CELLS = {
    (object_id, kind)
    for object_id, kind, _reason_text in OBLIGATION_RETENTION_APPLICABILITY_BASIS
}
_OBLIGATION_RETENTION_CELLS.update(
    ("vstd-accelerator-profile-registry", kind) for kind in REVIEW_KINDS
)
_OBLIGATION_RETENTION_CELLS.update(
    ("vstd-agency-surface-crosswalk-assets", kind)
    for kind in AGENCY_CROSSWALK_ADDITIVE_APPLIES
)
_OBLIGATION_RETENTION_CELLS.add(("vstd-domain-grounding-specimen", "FINBOT"))
OBLIGATION_RETENTION_APPLIES: dict[str, tuple[str, ...]] = {
    object_id: tuple(
        kind
        for kind in REVIEW_KINDS
        if (object_id, kind) in _OBLIGATION_RETENTION_CELLS
    )
    for object_id in sorted({object_id for object_id, _kind in _OBLIGATION_RETENTION_CELLS})
}


def obligation_retention_reason(object_id: str, kind: str) -> str:
    """Return one exact partition-review demand-only reason."""

    if kind not in OBLIGATION_RETENTION_APPLIES.get(object_id, ()):
        raise ValueError("PARTITION_REVIEW_OBLIGATION_RETENTION_UNDECLARED")
    return _reason(_SPECS[object_id], _REVIEWS[object_id], kind)


def _cell(
    spec: SemanticOwnershipSpec,
    review: _shared._Review,
    kind: str,
) -> tuple[str, str, tuple[str, ...]]:
    """Return the only admissible status, reason, and evidence paths for one cell."""
    status = _status(spec, review, kind)
    paths = () if status == "UNRESOLVED" else review.owned_paths
    return status, _reason(spec, review, kind), paths


def _verification_workflow_declarations() -> dict[str, dict[str, str]]:
    """Declare only workflow behavior visible at the runner boundary."""
    return {
        "CONTROLLER-0.1-feedback-and-authority": {
            "objectives": "Qualify the requested platform report and control publication of its raw evidence.",
            "feedback": "Platform and interpreter checks, the evidence-boundary step outcome and prerequisites declared with job dependencies.",
            "commands": "Execute named runner steps and permit the skipped-test summary and raw evidence upload when the evidence-boundary step succeeds.",
            "authority": "The hosted workflow declares step conditions, job dependencies and requested job permissions. Execution and effective authorization depend on the platform.",
        },
        "CONTROLLER-0.2-timing-and-stability": {
            "timing": "Order step conditions after the named feedback step and bound jobs by their declared timeouts in minutes.",
            "stability_assumptions": "Feedback is discrete workflow step and job status for the current run attempt. Cross-attempt convergence is UNKNOWN.",
            "operating_envelope": "The declared runner, matrix and event coordinates of these workflow files.",
            "saturation": "Named job timeouts constrain an attempt. Queue delay, worker availability and provider throttling are outside the declared feedback model.",
        },
        "CONTROLLER-0.3-intervention-and-failure": {
            "feedback_loss": "The raw upload and run summary conditions require a successful platform-evidence-boundary outcome.",
            "arbitration": "Each workflow job dependency and step condition guards its own command; the source defines no cross-run arbitration contract.",
            "intervention": "The boundary failure withholds the guarded upload and run summary.",
            "failure_behavior": "Missing evidence or failed boundary status blocks the guarded steps; previously written files and independently guarded outputs may remain.",
        },
        "TRANSACTION-0.1-effects-and-authority": {
            "effects": "Capture platform and test evidence, derive the bounded component report and request individual artifact uploads.",
            "preconditions": "Platform checks and report inputs are declared. Raw evidence upload requires success of the named public-boundary step.",
            "authorization": "Workflow conditions and requested GitHub runner permissions describe the declared authorization boundary. Runtime grants require run evidence.",
            "resources": "Runner-local environment and test files, the component report, and upload targets named by run identifier, attempt and matrix coordinate.",
        },
        "TRANSACTION-0.2-commit-and-failure": {
            "commit": "Each upload action requests its own artifact publication. The workflow has no shared commit step covering the group.",
            "abort": "A failed public-boundary step withholds only its guarded effects. An upload with no selected files reports an error.",
            "finality": "Run evidence from the artifact provider is needed to establish completion for each upload.",
            "partial_failure": "Local files or one artifact can exist while another step or upload fails. The declaration contains no group rollback.",
        },
        "TRANSACTION-0.3-retry-and-replay": {
            "duplicate_detection": "The declared upload names include the run identifier, attempt and matrix coordinate. Provider duplicate handling is outside the workflow source.",
            "idempotency": "A rerun carries its own attempt coordinate. The workflow declares no identical-effect guarantee across attempts.",
            "retry_limits": "The workflow declares per-job timeouts. The allowed number of platform reruns is UNKNOWN.",
            "replay": "Evaluate prerequisites and upload guards anew within the current run attempt.",
        },
        "ACTUATOR-0.1-command-to-effect": {
            "commands": "Fetch the named v1.5.0 Git tag and submit declared platform and coverage output steps.",
            "targets": "The checkout tag reference, platform-environment.json, coverage.json, and coverage.xml.",
            "effect_domains": "Runner checkout and files, with artifact upload requested in later steps.",
            "authority": "The workflow requests job-scoped permissions. Effective credentials and authority depend on the runner and platform policy.",
        },
        "ACTUATOR-0.2-response-and-limits": {
            "units_and_frames": "Process outcomes and artifact names within the selected job. No physical command units apply.",
            "response": "Selected evidence-boundary checks gate their corresponding uploads. Other upload steps have their own conditions.",
            "limits": "The workflow declares job timeouts. Remote endpoint availability and grant of permissions remain UNKNOWN.",
            "saturation": "Runner resource exhaustion and provider throttling have no established bound in these files.",
        },
        "ACTUATOR-0.3-feedback-and-interlocks": {
            "effect_feedback": "Selected boundary-check outcomes gate specific evidence uploads. Successful external effects require separate observation.",
            "interlocks": "The specifically boundary-gated evidence uploads require their selected check to succeed; not every artifact upload uses that gate.",
            "failure_states": "A failed or unavailable boundary check withholds the guarded upload. Partial files can precede a failed step.",
            "recovery": "A rerun, if provided by the platform, makes a new attempt. Rollback of files, Git references, or provider state remains UNKNOWN.",
        },
        "MEASUREMENT-0.1-phenomenon-and-method": {
            "phenomenon": "Runner operating system, architecture, interpreter and branch coverage of executed tests.",
            "method": "The platform step reads Python platform functions and runner variables. Coverage tools compute reports from the selected suite.",
            "source": "The active job runner and interpreter, workflow inputs and environment, and coverage data from the test run.",
            "observation_vs_estimate": "If the steps execute, the platform record contains reported identity and coverage summarizes the branches observed for that job and suite.",
        },
        "MEASUREMENT-0.2-units-time-and-uncertainty": {
            "units": "Identity and version values are categorical strings. Branch coverage uses counts and dimensionless ratios.",
            "reference_frame": "The selected matrix coordinate, run attempt, and code revision.",
            "observation_time": "The platform-contract job declares environment capture before its test step. The coverage report belongs to a separate job with no asserted cross-job ordering. Absolute observation timestamps remain UNKNOWN.",
            "arrival_time": "Some consuming jobs explicitly depend on producers; not every job is ordered. Exact artifact arrival latency remains UNKNOWN.",
            "uncertainty": "Image metadata, runtime assertions and run coordinates bound the intended observation. Accuracy of a given run requires run evidence.",
        },
        "MEASUREMENT-0.3-validity-and-missingness": {
            "validity": "The workflow checks platform and interpreter expectations and checks the release boundary of evidence files.",
            "missingness": "Missing required inputs, mismatches and failing report commands fail their steps. A partial file does not establish a valid observation.",
            "freshness": "The platform report includes the Git revision, GitHub run identifier and attempt for matching to the selected run.",
            "provenance": "The platform-environment step writes the observation file and coverage commands derive reports from the selected suite.",
        },
        "SENSOR-0.1-acquisition-and-observations": {
            "acquisition": "The inline Python platform step reads platform functions, interpreter version, and the declared runner environment.",
            "phenomena": "Runner system, machine, interpreter, runner image and workflow run identity.",
            "measurements": "Operating system and architecture identifiers, version strings and run identifiers.",
            "deployment": "The declared platform job matrix on GitHub-hosted runners.",
        },
        "SENSOR-0.2-calibration-and-envelope": {
            "calibration_applicability": "This acquisition reads digital metadata. No physical calibration claim is established by the metadata acquisition.",
            "calibration_evidence": "The source checks expected platform, machine, runner architecture, interpreter and image-identity presence; this is not calibration evidence.",
            "operating_range": "The workflow names runner images and platform matrix coordinates. Values outside the expected coordinate fail the check.",
            "drift": "The workflow requests image and runtime metadata per attempt. It does not itself establish independent truth or automatically compare attempts.",
        },
        "SENSOR-0.3-sampling-and-faults": {
            "sampling": "One inline environment capture is declared for each selected platform job attempt.",
            "latency": "Capture precedes test execution in the platform job. No sampling-to-report latency is established.",
            "fault_detection": "Missing required variables, empty image metadata and platform or interpreter mismatches fail the step.",
            "recovery": "A platform rerun may make a new attempt. Recovery of a missing or mismatched observation remains UNKNOWN.",
        },
    }


def _manifest_migration_ledger_declarations() -> dict[str, dict[str, str]]:
    """Bind the local transition journal at its exact declaration boundary."""
    return {
        "LEDGER-0.1-authoritative-history": {
            "history": "Read the exact prepared and committed records and the backup for the digest-selected transition under the external manifest-refresh journal.",
            "state": "Compare current manifest bytes with the prepared opening and candidate digests. Distinguish prepared, committed and abort or stale records.",
            "ordering": "The selected backup and prepared record precede replacement. The committed record binds the prepared receipt digest after closing checks.",
            "authority": "The selected installed refresh controller validates the plan, source and mechanism and holds the repository-coordinate journal lock. This is local transition authority.",
        },
        "LEDGER-0.2-accounting-invariants": {
            "units": "Discrete phase records, one exact selected manifest transition and content digests. There is no monetary unit.",
            "balance_rules": "The transition directory has one prepared and one committed filename. An existing accepted record must equal the bytes rederived for that record.",
            "rounding": "Phase counts and content digests are exact. The transition records use no numeric rounding.",
            "sources_and_sinks": "The installed publisher writes the selected journal using its guarded transition. Recovery may complete the selected commit marker, subject to exact state reconciliation.",
        },
        "LEDGER-0.3-correction-and-recovery": {
            "corrections": "Record abort or stale observations separately. A conflicting existing committed record is refused.",
            "replay": "Check the prepared record and source, mechanism, backup and target identities before recovering an interrupted transition.",
            "reconciliation": "Compare the observed target and census with the prepared opening and candidate coordinates under the selected lock.",
            "recovery": "Complete only an exact selected recoverable transition, then archive the recovered lock. Directory durability and general crash recovery remain UNKNOWN.",
        },
    }


_TEST_OWNER_DECLARATION_FIELDS = {'vstd-test-namespace-admission-regressions': {'ACTUATOR-0.1-command-to-effect': {'authority': 'The test '
                                                                                               'invocation and '
                                                                                               'selected '
                                                                                               'fixture inputs '
                                                                                               'do not grant '
                                                                                               'human, legal, '
                                                                                               'physical, '
                                                                                               'financial or '
                                                                                               'release '
                                                                                               'authority. '
                                                                                               'Actual '
                                                                                               'authority for '
                                                                                               'operations '
                                                                                               'outside the '
                                                                                               'fixture '
                                                                                               'remains '
                                                                                               'UNKNOWN.',
                                                                                  'commands': 'Selected tests '
                                                                                              'call '
                                                                                              'manifest-review '
                                                                                              'check, auto and '
                                                                                              'publication '
                                                                                              'operations and '
                                                                                              'invoke isolated '
                                                                                              'workers. Calls '
                                                                                              'use fixture '
                                                                                              'inputs; '
                                                                                              'commands made '
                                                                                              'by dependencies '
                                                                                              'or children '
                                                                                              'outside these '
                                                                                              'examples remain '
                                                                                              'UNKNOWN.',
                                                                                  'effect_domains': 'Selected '
                                                                                                    'examples '
                                                                                                    'exercise '
                                                                                                    'temporary '
                                                                                                    'file '
                                                                                                    'writes '
                                                                                                    'and '
                                                                                                    'process '
                                                                                                    'execution. '
                                                                                                    'No '
                                                                                                    'physical '
                                                                                                    'or '
                                                                                                    'real-money '
                                                                                                    'effect is '
                                                                                                    'established, '
                                                                                                    'and '
                                                                                                    'unobserved '
                                                                                                    'child or '
                                                                                                    'external '
                                                                                                    'effects '
                                                                                                    'remain '
                                                                                                    'UNKNOWN.',
                                                                                  'targets': 'The '
                                                                                             'manifest-review '
                                                                                             'fixture selects '
                                                                                             'a temporary '
                                                                                             'root, target '
                                                                                             'manifest and '
                                                                                             'journal; another '
                                                                                             'example selects '
                                                                                             'a child worker. '
                                                                                             'Complete '
                                                                                             'transitive file, '
                                                                                             'process and '
                                                                                             'endpoint targets '
                                                                                             'are UNKNOWN.'},
                                               'ACTUATOR-0.2-response-and-limits': {'limits': 'A selected '
                                                                                              'workflow-worker '
                                                                                              'test rejects '
                                                                                              'combined output '
                                                                                              'exceeding its '
                                                                                              'configured byte '
                                                                                              'limit; a '
                                                                                              'fresh-process '
                                                                                              'recovery test '
                                                                                              'supplies a '
                                                                                              '30-second '
                                                                                              'timeout. '
                                                                                              'Complete limits '
                                                                                              'across test '
                                                                                              'operations '
                                                                                              'remain UNKNOWN.',
                                                                                    'response': 'The selected '
                                                                                                'manifest-review '
                                                                                                'fixture '
                                                                                                'checks '
                                                                                                'NOT_WRITTEN, '
                                                                                                'WRITTEN or '
                                                                                                'refusal and '
                                                                                                'compares '
                                                                                                'target bytes. '
                                                                                                'These fixture '
                                                                                                'responses do '
                                                                                                'not establish '
                                                                                                'external-world '
                                                                                                'effects or '
                                                                                                'semantic '
                                                                                                'truth.',
                                                                                    'saturation': 'In a '
                                                                                                  'substituted-process '
                                                                                                  'fixture, '
                                                                                                  'output '
                                                                                                  'exceeding '
                                                                                                  'the '
                                                                                                  'configured '
                                                                                                  'capacity '
                                                                                                  'causes a '
                                                                                                  'capacity '
                                                                                                  'error and a '
                                                                                                  'kill '
                                                                                                  'request. '
                                                                                                  'Other '
                                                                                                  'saturation '
                                                                                                  'conditions '
                                                                                                  'and their '
                                                                                                  'effects '
                                                                                                  'remain '
                                                                                                  'UNKNOWN.',
                                                                                    'units_and_frames': 'Selected '
                                                                                                        'output '
                                                                                                        'limits '
                                                                                                        'and '
                                                                                                        'serialized '
                                                                                                        'lengths '
                                                                                                        'are '
                                                                                                        'bytes, '
                                                                                                        'timeout '
                                                                                                        'values '
                                                                                                        'are '
                                                                                                        'seconds, '
                                                                                                        'and '
                                                                                                        'record '
                                                                                                        'counts '
                                                                                                        'are '
                                                                                                        'dimensionless. '
                                                                                                        'The '
                                                                                                        'applicable '
                                                                                                        'units '
                                                                                                        'and '
                                                                                                        'reference '
                                                                                                        'frames '
                                                                                                        'of '
                                                                                                        'every '
                                                                                                        'other '
                                                                                                        'value '
                                                                                                        'remain '
                                                                                                        'UNKNOWN.'},
                                               'ACTUATOR-0.3-feedback-and-interlocks': {'effect_feedback': 'In '
                                                                                                           'a '
                                                                                                           'selected '
                                                                                                           'temporary-root '
                                                                                                           'test, '
                                                                                                           'the '
                                                                                                           'result '
                                                                                                           'reports '
                                                                                                           'write '
                                                                                                           'status '
                                                                                                           'and '
                                                                                                           'the '
                                                                                                           'test '
                                                                                                           'reads '
                                                                                                           'the '
                                                                                                           'target '
                                                                                                           'afterimage. '
                                                                                                           'Fixture '
                                                                                                           'inventory '
                                                                                                           'and '
                                                                                                           'source-coordinate '
                                                                                                           'providers '
                                                                                                           'are '
                                                                                                           'substituted; '
                                                                                                           'feedback '
                                                                                                           'from '
                                                                                                           'arbitrary '
                                                                                                           'children '
                                                                                                           'or '
                                                                                                           'external '
                                                                                                           'systems '
                                                                                                           'remains '
                                                                                                           'UNKNOWN.',
                                                                                        'failure_states': 'Selected '
                                                                                                          'checks '
                                                                                                          'expose '
                                                                                                          'capacity '
                                                                                                          'errors, '
                                                                                                          'stale-input '
                                                                                                          'refusals '
                                                                                                          'and '
                                                                                                          'interrupted '
                                                                                                          'child '
                                                                                                          'execution. '
                                                                                                          'Complete '
                                                                                                          'fault '
                                                                                                          'states '
                                                                                                          'and '
                                                                                                          'downstream '
                                                                                                          'or '
                                                                                                          'external '
                                                                                                          'effects '
                                                                                                          'remain '
                                                                                                          'UNKNOWN.',
                                                                                        'interlocks': 'A '
                                                                                                      'selected '
                                                                                                      'test '
                                                                                                      'changes '
                                                                                                      'source, '
                                                                                                      'ledger '
                                                                                                      'or '
                                                                                                      'target '
                                                                                                      'after '
                                                                                                      'planning '
                                                                                                      'and '
                                                                                                      'expects '
                                                                                                      'publication '
                                                                                                      'to '
                                                                                                      'refuse '
                                                                                                      'without '
                                                                                                      'changing '
                                                                                                      'the '
                                                                                                      'held '
                                                                                                      'target. '
                                                                                                      'This is '
                                                                                                      'a '
                                                                                                      'fixture-specific '
                                                                                                      'check, '
                                                                                                      'not '
                                                                                                      'proof '
                                                                                                      'of '
                                                                                                      'every '
                                                                                                      'interlock.',
                                                                                        'recovery': 'A '
                                                                                                    'selected '
                                                                                                    'test '
                                                                                                    'starts a '
                                                                                                    'fresh '
                                                                                                    'child '
                                                                                                    'after '
                                                                                                    'interruption '
                                                                                                    'before or '
                                                                                                    'after '
                                                                                                    'target '
                                                                                                    'replacement '
                                                                                                    'and '
                                                                                                    'checks '
                                                                                                    'retained-journal '
                                                                                                    'recovery '
                                                                                                    'or '
                                                                                                    'refusal '
                                                                                                    'after '
                                                                                                    'source '
                                                                                                    'drift. It '
                                                                                                    'substitutes '
                                                                                                    'fixture '
                                                                                                    'transport; '
                                                                                                    'production '
                                                                                                    'recovery '
                                                                                                    'remains '
                                                                                                    'UNKNOWN.'},
                                               'CONTROLLER-0.1-feedback-and-authority': {'authority': 'The '
                                                                                                      'tests '
                                                                                                      'exercise '
                                                                                                      'fixture '
                                                                                                      'invocations '
                                                                                                      'and '
                                                                                                      'selected '
                                                                                                      'checks, '
                                                                                                      'not '
                                                                                                      'operator '
                                                                                                      'approval. '
                                                                                                      'This '
                                                                                                      'source '
                                                                                                      'review '
                                                                                                      'grants '
                                                                                                      'no '
                                                                                                      'human, '
                                                                                                      'legal, '
                                                                                                      'physical, '
                                                                                                      'financial '
                                                                                                      'or '
                                                                                                      'release '
                                                                                                      'authority.',
                                                                                         'commands': 'Selected '
                                                                                                     'tests '
                                                                                                     'call '
                                                                                                     'inspection, '
                                                                                                     'manifest-review '
                                                                                                     'check '
                                                                                                     'and auto '
                                                                                                     'modes, '
                                                                                                     'and '
                                                                                                     'publication '
                                                                                                     'after '
                                                                                                     'inspection. '
                                                                                                     'Imported '
                                                                                                     'code and '
                                                                                                     'child '
                                                                                                     'processes '
                                                                                                     'may '
                                                                                                     'issue '
                                                                                                     'further '
                                                                                                     'calls; '
                                                                                                     'their '
                                                                                                     'complete '
                                                                                                     'command '
                                                                                                     'set '
                                                                                                     'remains '
                                                                                                     'UNKNOWN.',
                                                                                         'feedback': 'The '
                                                                                                     'selected '
                                                                                                     'diagnostic '
                                                                                                     'checks '
                                                                                                     'changed '
                                                                                                     'source '
                                                                                                     'or '
                                                                                                     'target '
                                                                                                     'and '
                                                                                                     'suppresses '
                                                                                                     'pending '
                                                                                                     'results; '
                                                                                                     'publication '
                                                                                                     'tests '
                                                                                                     'compare '
                                                                                                     'returned '
                                                                                                     'status '
                                                                                                     'and '
                                                                                                     'target '
                                                                                                     'bytes. '
                                                                                                     'Some '
                                                                                                     'dependencies '
                                                                                                     'are '
                                                                                                     'substituted, '
                                                                                                     'and '
                                                                                                     'complete '
                                                                                                     'runtime '
                                                                                                     'feedback '
                                                                                                     'remains '
                                                                                                     'UNKNOWN.',
                                                                                         'objectives': 'Selected '
                                                                                                       'tests '
                                                                                                       'check '
                                                                                                       'that '
                                                                                                       'pending-source '
                                                                                                       'diagnostics '
                                                                                                       'retain '
                                                                                                       'UNKNOWN '
                                                                                                       'and '
                                                                                                       'that a '
                                                                                                       'stale '
                                                                                                       'manifest-review '
                                                                                                       'plan '
                                                                                                       'does '
                                                                                                       'not '
                                                                                                       'replace '
                                                                                                       'the '
                                                                                                       'held '
                                                                                                       'fixture '
                                                                                                       'target. '
                                                                                                       'Objectives '
                                                                                                       'and '
                                                                                                       'guarantees '
                                                                                                       'for '
                                                                                                       'every '
                                                                                                       'owner '
                                                                                                       'path '
                                                                                                       'remain '
                                                                                                       'UNKNOWN.'},
                                               'CONTROLLER-0.2-timing-and-stability': {'operating_envelope': 'Selected '
                                                                                                             'examples '
                                                                                                             'use '
                                                                                                             'temporary '
                                                                                                             'roots, '
                                                                                                             'specified '
                                                                                                             'fixture '
                                                                                                             'bytes, '
                                                                                                             'a '
                                                                                                             'finite '
                                                                                                             'output '
                                                                                                             'cap '
                                                                                                             'and '
                                                                                                             'a '
                                                                                                             '30-second '
                                                                                                             'child '
                                                                                                             'timeout. '
                                                                                                             'A '
                                                                                                             'complete '
                                                                                                             'operating '
                                                                                                             'envelope '
                                                                                                             'for '
                                                                                                             'the '
                                                                                                             'test '
                                                                                                             'owner '
                                                                                                             'remains '
                                                                                                             'UNKNOWN.',
                                                                                       'saturation': 'A '
                                                                                                     'substituted-process '
                                                                                                     'test '
                                                                                                     'supplies '
                                                                                                     'output '
                                                                                                     'beyond a '
                                                                                                     'configured '
                                                                                                     'byte cap '
                                                                                                     'and '
                                                                                                     'expects '
                                                                                                     'a '
                                                                                                     'capacity '
                                                                                                     'error '
                                                                                                     'and kill '
                                                                                                     'request. '
                                                                                                     'Responses '
                                                                                                     'to other '
                                                                                                     'overloads '
                                                                                                     'and '
                                                                                                     'downstream '
                                                                                                     'saturation '
                                                                                                     'remain '
                                                                                                     'UNKNOWN.',
                                                                                       'stability_assumptions': 'These '
                                                                                                                'tests '
                                                                                                                'cover '
                                                                                                                'selected '
                                                                                                                'software '
                                                                                                                'checks '
                                                                                                                'and '
                                                                                                                'fixture '
                                                                                                                'outcomes, '
                                                                                                                'not '
                                                                                                                'a '
                                                                                                                'proved '
                                                                                                                'stable '
                                                                                                                'control '
                                                                                                                'loop '
                                                                                                                'or '
                                                                                                                'physical '
                                                                                                                'plant. '
                                                                                                                'Stability '
                                                                                                                'assumptions '
                                                                                                                'and '
                                                                                                                'behavior '
                                                                                                                'outside '
                                                                                                                'the '
                                                                                                                'selected '
                                                                                                                'cases '
                                                                                                                'remain '
                                                                                                                'UNKNOWN.',
                                                                                       'timing': 'The reviewed '
                                                                                                 'recovery '
                                                                                                 'test passes '
                                                                                                 'a 30-second '
                                                                                                 'timeout to '
                                                                                                 'each '
                                                                                                 'selected '
                                                                                                 'child '
                                                                                                 'invocation; '
                                                                                                 'diagnostic '
                                                                                                 'and '
                                                                                                 'publication '
                                                                                                 'checks have '
                                                                                                 'source-defined '
                                                                                                 'ordering. '
                                                                                                 'General '
                                                                                                 'elapsed-time '
                                                                                                 'bounds, '
                                                                                                 'scheduling '
                                                                                                 'and liveness '
                                                                                                 'remain '
                                                                                                 'UNKNOWN.'},
                                               'CONTROLLER-0.3-intervention-and-failure': {'arbitration': 'The '
                                                                                                          'selected '
                                                                                                          'tests '
                                                                                                          'exercise '
                                                                                                          'an '
                                                                                                          'order '
                                                                                                          'of '
                                                                                                          'plan, '
                                                                                                          'source '
                                                                                                          'or '
                                                                                                          'target '
                                                                                                          'change, '
                                                                                                          'and '
                                                                                                          'publication '
                                                                                                          'refusal. '
                                                                                                          'Arbitration '
                                                                                                          'among '
                                                                                                          'concurrent '
                                                                                                          'controllers '
                                                                                                          'or '
                                                                                                          'conflicting '
                                                                                                          'commands '
                                                                                                          'is '
                                                                                                          'UNKNOWN.',
                                                                                           'failure_behavior': 'Selected '
                                                                                                               'tests '
                                                                                                               'retain '
                                                                                                               'UNKNOWN '
                                                                                                               'or '
                                                                                                               'refuse '
                                                                                                               'after '
                                                                                                               'source '
                                                                                                               'drift, '
                                                                                                               'and '
                                                                                                               'exercise '
                                                                                                               'fresh-child '
                                                                                                               'journal '
                                                                                                               'recovery '
                                                                                                               'after '
                                                                                                               'an '
                                                                                                               'interruption. '
                                                                                                               'Some '
                                                                                                               'providers '
                                                                                                               'are '
                                                                                                               'substituted; '
                                                                                                               'failure '
                                                                                                               'behavior '
                                                                                                               'and '
                                                                                                               'recovery '
                                                                                                               'for '
                                                                                                               'all '
                                                                                                               'other '
                                                                                                               'cases '
                                                                                                               'remain '
                                                                                                               'UNKNOWN.',
                                                                                           'feedback_loss': 'A '
                                                                                                            'selected '
                                                                                                            'unavailable-root '
                                                                                                            'diagnostic '
                                                                                                            'returns '
                                                                                                            'UNKNOWN '
                                                                                                            'without '
                                                                                                            'authorizing '
                                                                                                            'publication, '
                                                                                                            'and '
                                                                                                            'a '
                                                                                                            'selected '
                                                                                                            'over-capacity '
                                                                                                            'worker '
                                                                                                            'result '
                                                                                                            'is '
                                                                                                            'refused. '
                                                                                                            'General '
                                                                                                            'detection '
                                                                                                            'and '
                                                                                                            'handling '
                                                                                                            'of '
                                                                                                            'lost '
                                                                                                            'feedback '
                                                                                                            'remain '
                                                                                                            'UNKNOWN.',
                                                                                           'intervention': 'The '
                                                                                                           'selected '
                                                                                                           'substituted-process '
                                                                                                           'test '
                                                                                                           'checks '
                                                                                                           'that '
                                                                                                           'over-capacity '
                                                                                                           'output '
                                                                                                           'triggers '
                                                                                                           'a '
                                                                                                           'kill '
                                                                                                           'request; '
                                                                                                           'a '
                                                                                                           'separate '
                                                                                                           'publication '
                                                                                                           'test '
                                                                                                           'refuses '
                                                                                                           'a '
                                                                                                           'stale '
                                                                                                           'plan. '
                                                                                                           'Other '
                                                                                                           'intervention '
                                                                                                           'authority '
                                                                                                           'and '
                                                                                                           'effects '
                                                                                                           'remain '
                                                                                                           'UNKNOWN.'},
                                               'MEASUREMENT-0.1-phenomenon-and-method': {'method': 'A selected '
                                                                                                   'fixture '
                                                                                                   'constructs '
                                                                                                   'inputs, '
                                                                                                   'invokes '
                                                                                                   'the named '
                                                                                                   'function '
                                                                                                   'or '
                                                                                                   'isolated '
                                                                                                   'worker, '
                                                                                                   'and '
                                                                                                   'compares '
                                                                                                   'the '
                                                                                                   'returned '
                                                                                                   'status, '
                                                                                                   'bytes or '
                                                                                                   'records '
                                                                                                   'with '
                                                                                                   'assertions. '
                                                                                                   'Some '
                                                                                                   'expected '
                                                                                                   'records '
                                                                                                   'use the '
                                                                                                   'same '
                                                                                                   'reconstruction '
                                                                                                   'family; '
                                                                                                   'independent '
                                                                                                   'completeness '
                                                                                                   'is '
                                                                                                   'UNKNOWN.',
                                                                                         'observation_vs_estimate': 'The '
                                                                                                                    'parent '
                                                                                                                    'directly '
                                                                                                                    'inspects '
                                                                                                                    'selected '
                                                                                                                    'return '
                                                                                                                    'codes, '
                                                                                                                    'output '
                                                                                                                    'bytes '
                                                                                                                    'and '
                                                                                                                    'fixture '
                                                                                                                    'values. '
                                                                                                                    'Child '
                                                                                                                    'internals, '
                                                                                                                    'descendant '
                                                                                                                    'effects '
                                                                                                                    'and '
                                                                                                                    'external '
                                                                                                                    'state '
                                                                                                                    'are '
                                                                                                                    'not '
                                                                                                                    'observed '
                                                                                                                    'by '
                                                                                                                    'those '
                                                                                                                    'checks; '
                                                                                                                    'any '
                                                                                                                    'estimate '
                                                                                                                    'or '
                                                                                                                    'broader '
                                                                                                                    'observation '
                                                                                                                    'is '
                                                                                                                    'UNKNOWN.',
                                                                                         'phenomenon': 'Selected '
                                                                                                       'tests '
                                                                                                       'inspect '
                                                                                                       'fixture '
                                                                                                       'results, '
                                                                                                       'pending-coordinate '
                                                                                                       'records, '
                                                                                                       'process '
                                                                                                       'exit '
                                                                                                       'codes '
                                                                                                       'and '
                                                                                                       'returned '
                                                                                                       'bytes. '
                                                                                                       'These '
                                                                                                       'are '
                                                                                                       'software '
                                                                                                       'observations; '
                                                                                                       'their '
                                                                                                       'correspondence '
                                                                                                       'to '
                                                                                                       'unobserved '
                                                                                                       'child '
                                                                                                       'state '
                                                                                                       'or '
                                                                                                       'external '
                                                                                                       'events '
                                                                                                       'is '
                                                                                                       'UNKNOWN.',
                                                                                         'source': 'Tests use '
                                                                                                   'synthetic '
                                                                                                   'values and '
                                                                                                   'fixture '
                                                                                                   'files. '
                                                                                                   'Some '
                                                                                                   'obtain a '
                                                                                                   'fixture '
                                                                                                   'path and '
                                                                                                   'digest '
                                                                                                   'from '
                                                                                                   'environment '
                                                                                                   'variables '
                                                                                                   'or pass a '
                                                                                                   'copy of '
                                                                                                   'the parent '
                                                                                                   'environment '
                                                                                                   'to child '
                                                                                                   'processes. '
                                                                                                   'Complete '
                                                                                                   'input '
                                                                                                   'selection '
                                                                                                   'and '
                                                                                                   'hermeticity '
                                                                                                   'remain '
                                                                                                   'UNKNOWN.'},
                                               'MEASUREMENT-0.2-units-time-and-uncertainty': {'arrival_time': 'The '
                                                                                                              'parent '
                                                                                                              'examines '
                                                                                                              'a '
                                                                                                              'selected '
                                                                                                              'child '
                                                                                                              'response '
                                                                                                              'after '
                                                                                                              'the '
                                                                                                              'invocation '
                                                                                                              'returns; '
                                                                                                              'no '
                                                                                                              'independent '
                                                                                                              'arrival '
                                                                                                              'timestamp '
                                                                                                              'or '
                                                                                                              'unobserved '
                                                                                                              'child '
                                                                                                              'event '
                                                                                                              'time '
                                                                                                              'is '
                                                                                                              'established. '
                                                                                                              'Other '
                                                                                                              'arrival '
                                                                                                              'ordering '
                                                                                                              'is '
                                                                                                              'UNKNOWN.',
                                                                                              'observation_time': 'Some '
                                                                                                                  'source '
                                                                                                                  'tests '
                                                                                                                  'specify '
                                                                                                                  'timeout '
                                                                                                                  'durations '
                                                                                                                  'or '
                                                                                                                  'synthetic '
                                                                                                                  'decision '
                                                                                                                  'times. '
                                                                                                                  'A '
                                                                                                                  'common '
                                                                                                                  'observation '
                                                                                                                  'clock, '
                                                                                                                  'its '
                                                                                                                  'precision '
                                                                                                                  'and '
                                                                                                                  'the '
                                                                                                                  'observation '
                                                                                                                  'time '
                                                                                                                  'of '
                                                                                                                  'every '
                                                                                                                  'result '
                                                                                                                  'are '
                                                                                                                  'UNKNOWN.',
                                                                                              'reference_frame': 'The '
                                                                                                                 'examples '
                                                                                                                 'use '
                                                                                                                 'the '
                                                                                                                 'selected '
                                                                                                                 'temporary '
                                                                                                                 'fixture, '
                                                                                                                 'parent '
                                                                                                                 'process '
                                                                                                                 'and '
                                                                                                                 'named '
                                                                                                                 'child '
                                                                                                                 'invocation. '
                                                                                                                 'Imported '
                                                                                                                 'code, '
                                                                                                                 'inherited '
                                                                                                                 'environment '
                                                                                                                 'and '
                                                                                                                 'transitive '
                                                                                                                 'file '
                                                                                                                 'or '
                                                                                                                 'network '
                                                                                                                 'endpoints '
                                                                                                                 'are '
                                                                                                                 'not '
                                                                                                                 'fully '
                                                                                                                 'bounded '
                                                                                                                 'by '
                                                                                                                 'the '
                                                                                                                 'test-source '
                                                                                                                 'paths; '
                                                                                                                 'their '
                                                                                                                 'complete '
                                                                                                                 'scope '
                                                                                                                 'is '
                                                                                                                 'UNKNOWN.',
                                                                                              'uncertainty': 'Fixture '
                                                                                                             'assertions '
                                                                                                             'provide '
                                                                                                             'bounded '
                                                                                                             'regression '
                                                                                                             'evidence, '
                                                                                                             'not '
                                                                                                             'quantitative '
                                                                                                             'measurement '
                                                                                                             'uncertainty '
                                                                                                             'or '
                                                                                                             'external-world '
                                                                                                             'truth. '
                                                                                                             'The '
                                                                                                             'accuracy, '
                                                                                                             'coverage '
                                                                                                             'and '
                                                                                                             'uncertainty '
                                                                                                             'of '
                                                                                                             'unobserved '
                                                                                                             'state '
                                                                                                             'remain '
                                                                                                             'UNKNOWN.',
                                                                                              'units': 'Selected '
                                                                                                       'tests '
                                                                                                       'use '
                                                                                                       'record '
                                                                                                       'counts '
                                                                                                       'as '
                                                                                                       'dimensionless '
                                                                                                       'integers, '
                                                                                                       'serialized '
                                                                                                       'lengths '
                                                                                                       'in '
                                                                                                       'bytes '
                                                                                                       'and '
                                                                                                       'process '
                                                                                                       'timeouts '
                                                                                                       'in '
                                                                                                       'seconds. '
                                                                                                       'Units '
                                                                                                       'and '
                                                                                                       'conversion '
                                                                                                       'rules '
                                                                                                       'for '
                                                                                                       'every '
                                                                                                       'other '
                                                                                                       'value '
                                                                                                       'remain '
                                                                                                       'UNKNOWN.'},
                                               'MEASUREMENT-0.3-validity-and-missingness': {'freshness': 'Selected '
                                                                                                         'checks '
                                                                                                         'bind '
                                                                                                         'a '
                                                                                                         'cursor '
                                                                                                         'or '
                                                                                                         'review '
                                                                                                         'plan '
                                                                                                         'to '
                                                                                                         'specified '
                                                                                                         'source, '
                                                                                                         'ledger '
                                                                                                         'or '
                                                                                                         'predecessor '
                                                                                                         'bytes '
                                                                                                         'and '
                                                                                                         'refuse '
                                                                                                         'the '
                                                                                                         'changed '
                                                                                                         'fixtures. '
                                                                                                         'Freshness '
                                                                                                         'of '
                                                                                                         'arbitrary '
                                                                                                         'dependencies, '
                                                                                                         'transient '
                                                                                                         'changes '
                                                                                                         'and '
                                                                                                         'every '
                                                                                                         'other '
                                                                                                         'result '
                                                                                                         'remains '
                                                                                                         'UNKNOWN.',
                                                                                            'missingness': 'Selected '
                                                                                                           'missing, '
                                                                                                           'stale '
                                                                                                           'or '
                                                                                                           'changed '
                                                                                                           'inputs '
                                                                                                           'produce '
                                                                                                           'an '
                                                                                                           'unavailable '
                                                                                                           'result, '
                                                                                                           'refusal '
                                                                                                           'or '
                                                                                                           'UNKNOWN '
                                                                                                           'as '
                                                                                                           'specified '
                                                                                                           'by '
                                                                                                           'each '
                                                                                                           'test. '
                                                                                                           'Missingness '
                                                                                                           'handling '
                                                                                                           'for '
                                                                                                           'every '
                                                                                                           'other '
                                                                                                           'route '
                                                                                                           'remains '
                                                                                                           'UNKNOWN.',
                                                                                            'provenance': 'The '
                                                                                                          'source '
                                                                                                          'review '
                                                                                                          'identifies '
                                                                                                          'the '
                                                                                                          'exact '
                                                                                                          'owned '
                                                                                                          'test '
                                                                                                          'files '
                                                                                                          'by '
                                                                                                          'path '
                                                                                                          'and '
                                                                                                          'digest. '
                                                                                                          'Individual '
                                                                                                          'fixture '
                                                                                                          'values '
                                                                                                          'and '
                                                                                                          'subprocess '
                                                                                                          'outputs '
                                                                                                          'have '
                                                                                                          'only '
                                                                                                          'the '
                                                                                                          'origins '
                                                                                                          'recorded '
                                                                                                          'by '
                                                                                                          'their '
                                                                                                          'tests; '
                                                                                                          'complete '
                                                                                                          'runtime '
                                                                                                          'provenance '
                                                                                                          'is '
                                                                                                          'UNKNOWN.',
                                                                                            'validity': 'Selected '
                                                                                                        'pagination '
                                                                                                        'and '
                                                                                                        'manifest-review '
                                                                                                        'tests '
                                                                                                        'compare '
                                                                                                        'fixture '
                                                                                                        'results '
                                                                                                        'with '
                                                                                                        'declared '
                                                                                                        'assertions '
                                                                                                        'and '
                                                                                                        'reject '
                                                                                                        'named '
                                                                                                        'drift '
                                                                                                        'cases. '
                                                                                                        'Validity '
                                                                                                        'conditions '
                                                                                                        'beyond '
                                                                                                        'those '
                                                                                                        'tested, '
                                                                                                        'including '
                                                                                                        'independent '
                                                                                                        'completeness, '
                                                                                                        'remain '
                                                                                                        'UNKNOWN.'},
                                               'POLICY-0.1-rules-and-precedence': {'decision_inputs': 'Selected '
                                                                                                      'tests '
                                                                                                      'supply '
                                                                                                      'fixture '
                                                                                                      'paths, '
                                                                                                      'source '
                                                                                                      'and '
                                                                                                      'ledger '
                                                                                                      'bytes, '
                                                                                                      'owner-decision '
                                                                                                      'selections '
                                                                                                      'and '
                                                                                                      'synthetic '
                                                                                                      'decisions. '
                                                                                                      'Some '
                                                                                                      'use '
                                                                                                      'environment-selected '
                                                                                                      'fixture '
                                                                                                      'coordinates '
                                                                                                      'or copy '
                                                                                                      'the '
                                                                                                      'parent '
                                                                                                      'environment '
                                                                                                      'to '
                                                                                                      'children; '
                                                                                                      'complete '
                                                                                                      'environment '
                                                                                                      'and '
                                                                                                      'input '
                                                                                                      'validity '
                                                                                                      'remain '
                                                                                                      'UNKNOWN.',
                                                                                   'defaults': 'The '
                                                                                               'owner-decision '
                                                                                               'test returns '
                                                                                               'NOT_SELECTED '
                                                                                               'when its '
                                                                                               'optional '
                                                                                               'selection is '
                                                                                               'absent. Other '
                                                                                               'selected tests '
                                                                                               'refuse or '
                                                                                               'retain UNKNOWN '
                                                                                               'for named '
                                                                                               'unavailable or '
                                                                                               'stale inputs; '
                                                                                               'defaults for '
                                                                                               'all other '
                                                                                               'routes remain '
                                                                                               'UNKNOWN.',
                                                                                   'precedence': 'Selected '
                                                                                                 'tests check '
                                                                                                 'that '
                                                                                                 'owner-decision '
                                                                                                 'selection '
                                                                                                 'and '
                                                                                                 'freshness '
                                                                                                 'are '
                                                                                                 'evaluated '
                                                                                                 'before '
                                                                                                 'accepting '
                                                                                                 'the '
                                                                                                 'corresponding '
                                                                                                 'fixture '
                                                                                                 'result. A '
                                                                                                 'complete '
                                                                                                 'cross-policy '
                                                                                                 'precedence '
                                                                                                 'and '
                                                                                                 'tie-breaking '
                                                                                                 'order '
                                                                                                 'remains '
                                                                                                 'UNKNOWN.',
                                                                                   'scope': 'This review '
                                                                                            'concerns the '
                                                                                            'owned '
                                                                                            'namespace-admission '
                                                                                            'regression source '
                                                                                            'and its selected '
                                                                                            'fixtures. It '
                                                                                            'grants no '
                                                                                            'operator, legal, '
                                                                                            'financial, '
                                                                                            'release or '
                                                                                            'whole-repository '
                                                                                            'policy '
                                                                                            'authority.'},
                                               'POLICY-0.2-authority-and-exceptions': {'activation': 'The '
                                                                                                     'owner-decision '
                                                                                                     'path is '
                                                                                                     'exercised '
                                                                                                     'when its '
                                                                                                     'selected '
                                                                                                     'policy '
                                                                                                     'and '
                                                                                                     'decision '
                                                                                                     'inputs '
                                                                                                     'are '
                                                                                                     'supplied. '
                                                                                                     'The '
                                                                                                     'absent-selection '
                                                                                                     'fixture '
                                                                                                     'returns '
                                                                                                     'NOT_SELECTED; '
                                                                                                     'activation '
                                                                                                     'for '
                                                                                                     'other '
                                                                                                     'policy '
                                                                                                     'mechanisms '
                                                                                                     'remains '
                                                                                                     'UNKNOWN.',
                                                                                       'authority': 'Selected '
                                                                                                    'owner-decision '
                                                                                                    'tests '
                                                                                                    'provide '
                                                                                                    'fixture '
                                                                                                    'policy '
                                                                                                    'and '
                                                                                                    'decision '
                                                                                                    'material '
                                                                                                    'and test '
                                                                                                    'configured-owner '
                                                                                                    'selection. '
                                                                                                    'This '
                                                                                                    'source '
                                                                                                    'review '
                                                                                                    'grants no '
                                                                                                    'human, '
                                                                                                    'legal, '
                                                                                                    'physical, '
                                                                                                    'financial '
                                                                                                    'or '
                                                                                                    'release '
                                                                                                    'authority; '
                                                                                                    'actual '
                                                                                                    'operator '
                                                                                                    'authorization '
                                                                                                    'remains '
                                                                                                    'UNKNOWN.',
                                                                                       'exceptions': 'Selected '
                                                                                                     'tests '
                                                                                                     'expect '
                                                                                                     'an '
                                                                                                     'unavailable '
                                                                                                     'error '
                                                                                                     'for an '
                                                                                                     'unreadable '
                                                                                                     'selected '
                                                                                                     'decision '
                                                                                                     'file and '
                                                                                                     'a '
                                                                                                     'currentness '
                                                                                                     'error '
                                                                                                     'for a '
                                                                                                     'stale '
                                                                                                     'decision. '
                                                                                                     'The '
                                                                                                     'complete '
                                                                                                     'exception '
                                                                                                     'and '
                                                                                                     'override '
                                                                                                     'policy '
                                                                                                     'remains '
                                                                                                     'UNKNOWN.',
                                                                                       'revisions': 'Selected '
                                                                                                    'tests '
                                                                                                    'bind '
                                                                                                    'policy '
                                                                                                    'and '
                                                                                                    'decision '
                                                                                                    'bytes to '
                                                                                                    'expected '
                                                                                                    'digests '
                                                                                                    'and check '
                                                                                                    'decision '
                                                                                                    'age. '
                                                                                                    'Policy-version '
                                                                                                    'history, '
                                                                                                    'revision '
                                                                                                    'authority '
                                                                                                    'and rules '
                                                                                                    'for all '
                                                                                                    'other '
                                                                                                    'revisions '
                                                                                                    'remain '
                                                                                                    'UNKNOWN.'},
                                               'POLICY-0.3-enforcement-and-decisions': {'bypass_handling': 'Selected '
                                                                                                           'tests '
                                                                                                           'reject '
                                                                                                           'changed '
                                                                                                           'source, '
                                                                                                           'ledger '
                                                                                                           'or '
                                                                                                           'target '
                                                                                                           'before '
                                                                                                           'fixture '
                                                                                                           'publication '
                                                                                                           'and '
                                                                                                           'reject '
                                                                                                           'stale '
                                                                                                           'or '
                                                                                                           'substituted '
                                                                                                           'owner '
                                                                                                           'decisions. '
                                                                                                           'Detection '
                                                                                                           'of '
                                                                                                           'every '
                                                                                                           'bypass '
                                                                                                           'and '
                                                                                                           'handling '
                                                                                                           'outside '
                                                                                                           'these '
                                                                                                           'paths '
                                                                                                           'remain '
                                                                                                           'UNKNOWN.',
                                                                                        'decision_evidence': 'Selected '
                                                                                                             'tests '
                                                                                                             'inspect '
                                                                                                             'returned '
                                                                                                             'status, '
                                                                                                             'decision '
                                                                                                             'identifiers '
                                                                                                             'and '
                                                                                                             'fixture '
                                                                                                             'reports, '
                                                                                                             'and '
                                                                                                             'bind '
                                                                                                             'selected '
                                                                                                             'policy, '
                                                                                                             'decision, '
                                                                                                             'source '
                                                                                                             'or '
                                                                                                             'ledger '
                                                                                                             'bytes. '
                                                                                                             'The '
                                                                                                             'provenance '
                                                                                                             'and '
                                                                                                             'sufficiency '
                                                                                                             'of '
                                                                                                             'evidence '
                                                                                                             'for '
                                                                                                             'every '
                                                                                                             'policy '
                                                                                                             'decision '
                                                                                                             'remain '
                                                                                                             'UNKNOWN.',
                                                                                        'enforcement_points': 'Selected '
                                                                                                              'enforcement '
                                                                                                              'calls '
                                                                                                              'include '
                                                                                                              'owner-decision '
                                                                                                              'admission '
                                                                                                              'and '
                                                                                                              'manifest-review '
                                                                                                              'publication '
                                                                                                              'after '
                                                                                                              'a '
                                                                                                              'plan '
                                                                                                              'is '
                                                                                                              'inspected. '
                                                                                                              'These '
                                                                                                              'examples '
                                                                                                              'do '
                                                                                                              'not '
                                                                                                              'enumerate '
                                                                                                              'all '
                                                                                                              'enforcement '
                                                                                                              'points; '
                                                                                                              'complete '
                                                                                                              'coverage '
                                                                                                              'remains '
                                                                                                              'UNKNOWN.',
                                                                                        'unavailable_behavior': 'An '
                                                                                                                'unreadable '
                                                                                                                'selected '
                                                                                                                'owner-decision '
                                                                                                                'file '
                                                                                                                'raises '
                                                                                                                'a '
                                                                                                                'bounded '
                                                                                                                'unavailable '
                                                                                                                'error; '
                                                                                                                'selected '
                                                                                                                'drift '
                                                                                                                'tests '
                                                                                                                'refuse '
                                                                                                                'publication. '
                                                                                                                'Other '
                                                                                                                'unavailable '
                                                                                                                'inputs '
                                                                                                                'may '
                                                                                                                'have '
                                                                                                                'different '
                                                                                                                'source-defined '
                                                                                                                'outcomes '
                                                                                                                'and '
                                                                                                                'remain '
                                                                                                                'UNKNOWN '
                                                                                                                'until '
                                                                                                                'reviewed.'},
                                               'PROTOCOL-0.1-participants-and-states': {'participants': 'Selected '
                                                                                                        'examples '
                                                                                                        'include '
                                                                                                        'a '
                                                                                                        'parent '
                                                                                                        'test '
                                                                                                        'process '
                                                                                                        'and a '
                                                                                                        'manifest '
                                                                                                        'or '
                                                                                                        'workflow '
                                                                                                        'worker, '
                                                                                                        'with '
                                                                                                        'fixture '
                                                                                                        'files '
                                                                                                        'and a '
                                                                                                        'journal '
                                                                                                        'as '
                                                                                                        'resources. '
                                                                                                        'Other '
                                                                                                        'participants '
                                                                                                        'and '
                                                                                                        'externally '
                                                                                                        'supplied '
                                                                                                        'identities '
                                                                                                        'remain '
                                                                                                        'UNKNOWN.',
                                                                                        'roles': 'The parent '
                                                                                                 'invokes and '
                                                                                                 'inspects a '
                                                                                                 'selected '
                                                                                                 'worker; '
                                                                                                 'selected '
                                                                                                 'manifest-review '
                                                                                                 'operations '
                                                                                                 'inspect or '
                                                                                                 'publish a '
                                                                                                 'temporary '
                                                                                                 'fixture. A '
                                                                                                 'substituted '
                                                                                                 'fake worker '
                                                                                                 'is used in '
                                                                                                 'workflow-response '
                                                                                                 'controls; '
                                                                                                 'other '
                                                                                                 'participant '
                                                                                                 'authority '
                                                                                                 'remains '
                                                                                                 'UNKNOWN.',
                                                                                        'states': 'Selected '
                                                                                                  'fixture '
                                                                                                  'assertions '
                                                                                                  'expect '
                                                                                                  'statuses '
                                                                                                  'including '
                                                                                                  'UNKNOWN, '
                                                                                                  'NOT_WRITTEN '
                                                                                                  'and '
                                                                                                  'WRITTEN, '
                                                                                                  'and accept '
                                                                                                  'either '
                                                                                                  'WRITTEN or '
                                                                                                  'RECOVERED_PRIOR_WRITE '
                                                                                                  'during '
                                                                                                  'recovery. '
                                                                                                  'These are '
                                                                                                  'not a '
                                                                                                  'complete '
                                                                                                  'protocol '
                                                                                                  'state '
                                                                                                  'model; '
                                                                                                  'other '
                                                                                                  'states '
                                                                                                  'remain '
                                                                                                  'UNKNOWN.',
                                                                                        'transitions': 'Selected '
                                                                                                       'tests '
                                                                                                       'perform '
                                                                                                       'check, '
                                                                                                       'initial '
                                                                                                       'fixture '
                                                                                                       'publication '
                                                                                                       'and '
                                                                                                       'repeat, '
                                                                                                       'and '
                                                                                                       'separately '
                                                                                                       'interrupt '
                                                                                                       'then '
                                                                                                       'invoke '
                                                                                                       'recovery. '
                                                                                                       'They '
                                                                                                       'do not '
                                                                                                       'establish '
                                                                                                       'an '
                                                                                                       'exhaustive '
                                                                                                       'protocol '
                                                                                                       'transition '
                                                                                                       'system; '
                                                                                                       'other '
                                                                                                       'transitions '
                                                                                                       'remain '
                                                                                                       'UNKNOWN.'},
                                               'PROTOCOL-0.2-ordering-and-replay': {'compatibility': 'Selected '
                                                                                                     'workflow-response '
                                                                                                     'controls '
                                                                                                     'accept '
                                                                                                     'the '
                                                                                                     'expected '
                                                                                                     'schema '
                                                                                                     'version '
                                                                                                     'and '
                                                                                                     'reject '
                                                                                                     'tested '
                                                                                                     'protocol, '
                                                                                                     'path or '
                                                                                                     'source-digest '
                                                                                                     'substitutions. '
                                                                                                     'The '
                                                                                                     'process '
                                                                                                     'is '
                                                                                                     'substituted; '
                                                                                                     'general '
                                                                                                     'version '
                                                                                                     'and peer '
                                                                                                     'compatibility '
                                                                                                     'remain '
                                                                                                     'UNKNOWN.',
                                                                                    'message_authority': 'Selected '
                                                                                                         'fixture '
                                                                                                         'requests, '
                                                                                                         'response '
                                                                                                         'bytes '
                                                                                                         'and '
                                                                                                         'source '
                                                                                                         'pins '
                                                                                                         'are '
                                                                                                         'checked '
                                                                                                         'by '
                                                                                                         'their '
                                                                                                         'tests. '
                                                                                                         'This '
                                                                                                         'provides '
                                                                                                         'no '
                                                                                                         'external '
                                                                                                         'operator, '
                                                                                                         'legal, '
                                                                                                         'financial '
                                                                                                         'or '
                                                                                                         'release '
                                                                                                         'authority; '
                                                                                                         'other '
                                                                                                         'message '
                                                                                                         'authority '
                                                                                                         'remains '
                                                                                                         'UNKNOWN.',
                                                                                    'ordering': 'Selected '
                                                                                                'tests inspect '
                                                                                                'a review plan '
                                                                                                'before '
                                                                                                'mutating '
                                                                                                'source, '
                                                                                                'ledger or '
                                                                                                'target and '
                                                                                                'require '
                                                                                                'publication '
                                                                                                'refusal; a '
                                                                                                'recovery '
                                                                                                'fixture '
                                                                                                'interrupts '
                                                                                                'after '
                                                                                                'preparation '
                                                                                                'or '
                                                                                                'replacement '
                                                                                                'before a new '
                                                                                                'child runs. '
                                                                                                'Global '
                                                                                                'ordering and '
                                                                                                'concurrent '
                                                                                                'histories '
                                                                                                'remain '
                                                                                                'UNKNOWN.',
                                                                                    'replay': 'A selected '
                                                                                              'retained-journal '
                                                                                              'test starts a '
                                                                                              'fresh child '
                                                                                              'after '
                                                                                              'interruption; '
                                                                                              'unchanged '
                                                                                              'fixtures '
                                                                                              'recover and '
                                                                                              'changed source '
                                                                                              'or ledger is '
                                                                                              'refused. '
                                                                                              'Fixture '
                                                                                              'inventory and '
                                                                                              'source-coordinate '
                                                                                              'providers are '
                                                                                              'substituted; '
                                                                                              'production '
                                                                                              'replay remains '
                                                                                              'UNKNOWN.'},
                                               'PROTOCOL-0.3-failures-and-progress': {'failure_assumptions': 'Selected '
                                                                                                             'controls '
                                                                                                             'cover '
                                                                                                             'truncated '
                                                                                                             'worker '
                                                                                                             'output, '
                                                                                                             'output '
                                                                                                             'capacity, '
                                                                                                             'stale '
                                                                                                             'plan '
                                                                                                             'inputs '
                                                                                                             'and '
                                                                                                             'interrupted '
                                                                                                             'fixture '
                                                                                                             'publication. '
                                                                                                             'Behavior '
                                                                                                             'for '
                                                                                                             'other '
                                                                                                             'failure '
                                                                                                             'modes '
                                                                                                             'and '
                                                                                                             'transitive '
                                                                                                             'child '
                                                                                                             'effects '
                                                                                                             'remains '
                                                                                                             'UNKNOWN.',
                                                                                      'liveness': 'The '
                                                                                                  'recovery '
                                                                                                  'fixture '
                                                                                                  'uses a '
                                                                                                  '30-second '
                                                                                                  'timeout for '
                                                                                                  'each '
                                                                                                  'selected '
                                                                                                  'child call. '
                                                                                                  'Eventual '
                                                                                                  'recovery, '
                                                                                                  'scheduling '
                                                                                                  'fairness '
                                                                                                  'and broader '
                                                                                                  'liveness '
                                                                                                  'are '
                                                                                                  'UNKNOWN.',
                                                                                      'recovery': 'A selected '
                                                                                                  'child '
                                                                                                  'interruption '
                                                                                                  'and '
                                                                                                  'fresh-child '
                                                                                                  'recovery '
                                                                                                  'test checks '
                                                                                                  'retained-journal '
                                                                                                  'outcomes '
                                                                                                  'and refusal '
                                                                                                  'after '
                                                                                                  'source or '
                                                                                                  'ledger '
                                                                                                  'drift. '
                                                                                                  'Fixture '
                                                                                                  'transport '
                                                                                                  'is '
                                                                                                  'substituted; '
                                                                                                  'recovery '
                                                                                                  'for '
                                                                                                  'production '
                                                                                                  'and other '
                                                                                                  'failures '
                                                                                                  'remains '
                                                                                                  'UNKNOWN.',
                                                                                      'safety': 'Selected '
                                                                                                'stale-plan '
                                                                                                'tests check '
                                                                                                'the held '
                                                                                                'target is '
                                                                                                'unchanged on '
                                                                                                'refusal; '
                                                                                                'fake-process '
                                                                                                'overflow '
                                                                                                'tests check a '
                                                                                                'kill request. '
                                                                                                'General '
                                                                                                'safety, '
                                                                                                'isolation and '
                                                                                                'external-effect '
                                                                                                'prevention '
                                                                                                'remain '
                                                                                                'UNKNOWN.'},
                                               'SENSOR-0.1-acquisition-and-observations': {'acquisition': 'A '
                                                                                                          'selected '
                                                                                                          'fixture '
                                                                                                          'invokes '
                                                                                                          'an '
                                                                                                          'isolated '
                                                                                                          'manifest '
                                                                                                          'worker '
                                                                                                          'and '
                                                                                                          'reads '
                                                                                                          'the '
                                                                                                          'parent-visible '
                                                                                                          'return '
                                                                                                          'code '
                                                                                                          'and '
                                                                                                          'standard-output '
                                                                                                          'bytes; '
                                                                                                          'other '
                                                                                                          'tests '
                                                                                                          'inspect '
                                                                                                          'pending '
                                                                                                          'records. '
                                                                                                          'Complete '
                                                                                                          'acquisition '
                                                                                                          'paths '
                                                                                                          'and '
                                                                                                          'child-internal '
                                                                                                          'observations '
                                                                                                          'remain '
                                                                                                          'UNKNOWN.',
                                                                                           'deployment': 'The '
                                                                                                         'examples '
                                                                                                         'run '
                                                                                                         'in '
                                                                                                         'selected '
                                                                                                         'test '
                                                                                                         'processes, '
                                                                                                         'temporary '
                                                                                                         'fixture '
                                                                                                         'roots '
                                                                                                         'and '
                                                                                                         'an '
                                                                                                         'isolated '
                                                                                                         'child '
                                                                                                         'invocation. '
                                                                                                         'Imported '
                                                                                                         'modules, '
                                                                                                         'inherited '
                                                                                                         'environment '
                                                                                                         'and '
                                                                                                         'transitive '
                                                                                                         'resources '
                                                                                                         'are '
                                                                                                         'not '
                                                                                                         'completely '
                                                                                                         'bounded; '
                                                                                                         'other '
                                                                                                         'deployment '
                                                                                                         'conditions '
                                                                                                         'remain '
                                                                                                         'UNKNOWN.',
                                                                                           'measurements': 'The '
                                                                                                           'reviewed '
                                                                                                           'examples '
                                                                                                           'include '
                                                                                                           'exit '
                                                                                                           'codes, '
                                                                                                           'serialized '
                                                                                                           'byte '
                                                                                                           'lengths '
                                                                                                           'and '
                                                                                                           'dimensionless '
                                                                                                           'record '
                                                                                                           'counts. '
                                                                                                           'No '
                                                                                                           'measurement '
                                                                                                           'value '
                                                                                                           'or '
                                                                                                           'unit '
                                                                                                           'is '
                                                                                                           'asserted '
                                                                                                           'for '
                                                                                                           'unexamined '
                                                                                                           'inputs.',
                                                                                           'phenomena': 'Selected '
                                                                                                        'checks '
                                                                                                        'inspect '
                                                                                                        'software '
                                                                                                        'results, '
                                                                                                        'returned '
                                                                                                        'bytes, '
                                                                                                        'fixture '
                                                                                                        'counts '
                                                                                                        'and '
                                                                                                        'diagnostics. '
                                                                                                        'They '
                                                                                                        'do '
                                                                                                        'not '
                                                                                                        'establish '
                                                                                                        'unobserved '
                                                                                                        'child, '
                                                                                                        'physical '
                                                                                                        'or '
                                                                                                        'external-world '
                                                                                                        'state.'},
                                               'SENSOR-0.2-calibration-and-envelope': {'calibration_applicability': 'The '
                                                                                                                    'selected '
                                                                                                                    'parent-interface '
                                                                                                                    'examples '
                                                                                                                    'observe '
                                                                                                                    'digital '
                                                                                                                    'process '
                                                                                                                    'and '
                                                                                                                    'fixture '
                                                                                                                    'values, '
                                                                                                                    'not '
                                                                                                                    'physical '
                                                                                                                    'quantities. '
                                                                                                                    'Whether '
                                                                                                                    'any '
                                                                                                                    'other '
                                                                                                                    'dependency '
                                                                                                                    'or '
                                                                                                                    'use '
                                                                                                                    'requires '
                                                                                                                    'physical '
                                                                                                                    'calibration '
                                                                                                                    'remains '
                                                                                                                    'UNKNOWN.',
                                                                                       'calibration_evidence': 'The '
                                                                                                               'selected '
                                                                                                               'parent-interface '
                                                                                                               'examples '
                                                                                                               'supply '
                                                                                                               'no '
                                                                                                               'metrological '
                                                                                                               'calibration '
                                                                                                               'evidence. '
                                                                                                               'A '
                                                                                                               'source '
                                                                                                               'hash '
                                                                                                               'or '
                                                                                                               'parser '
                                                                                                               'compatibility '
                                                                                                               'check '
                                                                                                               'is '
                                                                                                               'not '
                                                                                                               'calibration; '
                                                                                                               'calibration '
                                                                                                               'of '
                                                                                                               'other '
                                                                                                               'acquisition '
                                                                                                               'paths '
                                                                                                               'remains '
                                                                                                               'UNKNOWN.',
                                                                                       'drift': 'A selected '
                                                                                                'cursor test '
                                                                                                'changes the '
                                                                                                'source digest '
                                                                                                'or '
                                                                                                'predecessor '
                                                                                                'and expects '
                                                                                                'refusal; a '
                                                                                                'separate '
                                                                                                'selected plan '
                                                                                                'test refuses '
                                                                                                'changed '
                                                                                                'source, '
                                                                                                'ledger or '
                                                                                                'target. '
                                                                                                'Measurement '
                                                                                                'drift and all '
                                                                                                'other '
                                                                                                'freshness '
                                                                                                'conditions '
                                                                                                'remain '
                                                                                                'UNKNOWN.',
                                                                                       'operating_range': 'Selected '
                                                                                                          'workflow-worker '
                                                                                                          'controls '
                                                                                                          'use '
                                                                                                          'a '
                                                                                                          'configured '
                                                                                                          'combined '
                                                                                                          'output-byte '
                                                                                                          'cap '
                                                                                                          'and '
                                                                                                          'a '
                                                                                                          'synthetic '
                                                                                                          'process; '
                                                                                                          'selected '
                                                                                                          'pagination '
                                                                                                          'uses '
                                                                                                          'bounded '
                                                                                                          'page '
                                                                                                          'sizes. '
                                                                                                          'The '
                                                                                                          'complete '
                                                                                                          'operating '
                                                                                                          'range '
                                                                                                          'remains '
                                                                                                          'UNKNOWN.'},
                                               'SENSOR-0.3-sampling-and-faults': {'fault_detection': 'Selected '
                                                                                                     'tests '
                                                                                                     'refuse '
                                                                                                     'changed '
                                                                                                     'cursor '
                                                                                                     'or '
                                                                                                     'predecessor '
                                                                                                     'bindings '
                                                                                                     'and '
                                                                                                     'report '
                                                                                                     'an '
                                                                                                     'unavailable '
                                                                                                     'workflow '
                                                                                                     'parser '
                                                                                                     'for '
                                                                                                     'truncated '
                                                                                                     'output. '
                                                                                                     'Fake-process '
                                                                                                     'controls '
                                                                                                     'exercise '
                                                                                                     'output '
                                                                                                     'overflow; '
                                                                                                     'complete '
                                                                                                     'fault '
                                                                                                     'coverage '
                                                                                                     'remains '
                                                                                                     'UNKNOWN.',
                                                                                  'latency': 'The selected '
                                                                                             'fresh-child '
                                                                                             'recovery test '
                                                                                             'supplies a '
                                                                                             '30-second '
                                                                                             'timeout per '
                                                                                             'subprocess call. '
                                                                                             'Observation '
                                                                                             'latency, '
                                                                                             'scheduling '
                                                                                             'guarantees and '
                                                                                             'response-time '
                                                                                             'distributions '
                                                                                             'remain UNKNOWN.',
                                                                                  'recovery': 'A selected '
                                                                                              'retained-journal '
                                                                                              'fixture '
                                                                                              'restarts a '
                                                                                              'child after '
                                                                                              'interruption '
                                                                                              'and checks '
                                                                                              'recovery or '
                                                                                              'refusal after '
                                                                                              'source or '
                                                                                              'ledger drift. '
                                                                                              'Fixture '
                                                                                              'transport is '
                                                                                              'substituted; '
                                                                                              'production and '
                                                                                              'general sensor '
                                                                                              'recovery remain '
                                                                                              'UNKNOWN.',
                                                                                  'sampling': 'A selected '
                                                                                              'fixture reads '
                                                                                              'the child '
                                                                                              'result after '
                                                                                              'process '
                                                                                              'completion; '
                                                                                              'pagination '
                                                                                              'tests request '
                                                                                              'successive '
                                                                                              'pages of a '
                                                                                              'synthetic '
                                                                                              'finite record '
                                                                                              'set. Sampling '
                                                                                              'cadence and '
                                                                                              'continuous '
                                                                                              'observation are '
                                                                                              'UNKNOWN.'},
                                               'TRANSACTION-0.1-effects-and-authority': {'authorization': 'Selected '
                                                                                                          'fixture '
                                                                                                          'tests '
                                                                                                          'invoke '
                                                                                                          'source-defined '
                                                                                                          'review '
                                                                                                          'operations '
                                                                                                          'and '
                                                                                                          'provide '
                                                                                                          'test '
                                                                                                          'policy '
                                                                                                          'or '
                                                                                                          'decision '
                                                                                                          'inputs. '
                                                                                                          'The '
                                                                                                          'review '
                                                                                                          'does '
                                                                                                          'not '
                                                                                                          'grant '
                                                                                                          'operator, '
                                                                                                          'human, '
                                                                                                          'legal, '
                                                                                                          'financial '
                                                                                                          'or '
                                                                                                          'release '
                                                                                                          'authority; '
                                                                                                          'real '
                                                                                                          'authorization '
                                                                                                          'remains '
                                                                                                          'UNKNOWN.',
                                                                                         'effects': 'Selected '
                                                                                                    'tests '
                                                                                                    'create or '
                                                                                                    'replace '
                                                                                                    'temporary '
                                                                                                    'manifest '
                                                                                                    'and '
                                                                                                    'journal '
                                                                                                    'files and '
                                                                                                    'invoke '
                                                                                                    'child '
                                                                                                    'workers. '
                                                                                                    'Imported '
                                                                                                    'dependencies '
                                                                                                    'and '
                                                                                                    'children '
                                                                                                    'may have '
                                                                                                    'additional '
                                                                                                    'effects; '
                                                                                                    'complete '
                                                                                                    'transitive '
                                                                                                    'effects '
                                                                                                    'and '
                                                                                                    'external '
                                                                                                    'effects '
                                                                                                    'remain '
                                                                                                    'UNKNOWN.',
                                                                                         'preconditions': 'Selected '
                                                                                                          'tests '
                                                                                                          'prepare '
                                                                                                          'fixture '
                                                                                                          'roots '
                                                                                                          'and '
                                                                                                          'inputs '
                                                                                                          'and, '
                                                                                                          'for '
                                                                                                          'publication, '
                                                                                                          'a '
                                                                                                          'review '
                                                                                                          'plan '
                                                                                                          'and '
                                                                                                          'journal. '
                                                                                                          'Some '
                                                                                                          'child '
                                                                                                          'processes '
                                                                                                          'inherit '
                                                                                                          'or '
                                                                                                          'receive '
                                                                                                          'a '
                                                                                                          'copy '
                                                                                                          'of '
                                                                                                          'the '
                                                                                                          'parent '
                                                                                                          'environment. '
                                                                                                          'Complete '
                                                                                                          'environment '
                                                                                                          'selection, '
                                                                                                          'hermeticity '
                                                                                                          'and '
                                                                                                          'current-source '
                                                                                                          'identity '
                                                                                                          'require '
                                                                                                          'separate '
                                                                                                          'checks.',
                                                                                         'resources': 'Selected '
                                                                                                      'examples '
                                                                                                      'use '
                                                                                                      'fixture '
                                                                                                      'roots, '
                                                                                                      'files, '
                                                                                                      'journals, '
                                                                                                      'process '
                                                                                                      'streams '
                                                                                                      'and '
                                                                                                      'child '
                                                                                                      'processes. '
                                                                                                      'Imported '
                                                                                                      'code '
                                                                                                      'and '
                                                                                                      'inherited '
                                                                                                      'environment '
                                                                                                      'may '
                                                                                                      'introduce '
                                                                                                      'other '
                                                                                                      'resources '
                                                                                                      'or '
                                                                                                      'endpoints; '
                                                                                                      'the '
                                                                                                      'complete '
                                                                                                      'resource '
                                                                                                      'boundary '
                                                                                                      'is '
                                                                                                      'UNKNOWN.'},
                                               'TRANSACTION-0.2-commit-and-failure': {'abort': 'Selected '
                                                                                               'source, ledger '
                                                                                               'or target '
                                                                                               'changes after '
                                                                                               'inspection '
                                                                                               'cause the '
                                                                                               'fixture '
                                                                                               'publisher to '
                                                                                               'refuse, and '
                                                                                               'the test '
                                                                                               'checks that '
                                                                                               'the held '
                                                                                               'target bytes '
                                                                                               'remain '
                                                                                               'unchanged. '
                                                                                               'Abort behavior '
                                                                                               'for other '
                                                                                               'operations '
                                                                                               'remains '
                                                                                               'UNKNOWN.',
                                                                                      'commit': 'In the '
                                                                                                'selected '
                                                                                                'manifest-review '
                                                                                                'fixture, the '
                                                                                                'test observes '
                                                                                                'the target '
                                                                                                'replacement '
                                                                                                'and a WRITTEN '
                                                                                                'result, with '
                                                                                                'a retained '
                                                                                                'journal. The '
                                                                                                'fixture '
                                                                                                'substitutes '
                                                                                                'source-coordinate '
                                                                                                'and inventory '
                                                                                                'providers; '
                                                                                                'general '
                                                                                                'atomicity and '
                                                                                                'durability '
                                                                                                'are UNKNOWN.',
                                                                                      'finality': 'A selected '
                                                                                                  'successful '
                                                                                                  'fixture '
                                                                                                  'recovery '
                                                                                                  'leaves one '
                                                                                                  'committed '
                                                                                                  'journal '
                                                                                                  'record and '
                                                                                                  'no active '
                                                                                                  'lock. '
                                                                                                  'Persistence '
                                                                                                  'across '
                                                                                                  'arbitrary '
                                                                                                  'crashes, '
                                                                                                  'external '
                                                                                                  'systems and '
                                                                                                  'production '
                                                                                                  'conditions '
                                                                                                  'is UNKNOWN; '
                                                                                                  'the result '
                                                                                                  'grants no '
                                                                                                  'publication '
                                                                                                  'authority.',
                                                                                      'partial_failure': 'A '
                                                                                                         'selected '
                                                                                                         'test '
                                                                                                         'interrupts '
                                                                                                         'a '
                                                                                                         'child '
                                                                                                         'after '
                                                                                                         'journal '
                                                                                                         'preparation '
                                                                                                         'or '
                                                                                                         'target '
                                                                                                         'replacement '
                                                                                                         'and '
                                                                                                         'retries '
                                                                                                         'with '
                                                                                                         'the '
                                                                                                         'retained '
                                                                                                         'journal; '
                                                                                                         'changed '
                                                                                                         'source '
                                                                                                         'or '
                                                                                                         'ledger '
                                                                                                         'causes '
                                                                                                         'refusal. '
                                                                                                         'Fixture '
                                                                                                         'transport '
                                                                                                         'substitutions '
                                                                                                         'limit '
                                                                                                         'the '
                                                                                                         'result, '
                                                                                                         'and '
                                                                                                         'other '
                                                                                                         'partial '
                                                                                                         'failures '
                                                                                                         'remain '
                                                                                                         'UNKNOWN.'},
                                               'TRANSACTION-0.3-retry-and-replay': {'duplicate_detection': 'The '
                                                                                                           'selected '
                                                                                                           'repeat '
                                                                                                           'check '
                                                                                                           'compares '
                                                                                                           'the '
                                                                                                           'operation '
                                                                                                           'outcome '
                                                                                                           'and '
                                                                                                           'retained '
                                                                                                           'target '
                                                                                                           'bytes; '
                                                                                                           'owner-decision '
                                                                                                           'tests '
                                                                                                           'reject '
                                                                                                           'selected '
                                                                                                           'substituted '
                                                                                                           'decision '
                                                                                                           'identities. '
                                                                                                           'A '
                                                                                                           'general '
                                                                                                           'transaction '
                                                                                                           'duplicate-detection '
                                                                                                           'key '
                                                                                                           'and '
                                                                                                           'policy '
                                                                                                           'remain '
                                                                                                           'UNKNOWN.',
                                                                                    'idempotency': 'For the '
                                                                                                   'selected '
                                                                                                   'unchanged '
                                                                                                   'fixture, a '
                                                                                                   'repeat '
                                                                                                   'reports '
                                                                                                   'NOT_WRITTEN '
                                                                                                   'and '
                                                                                                   'preserves '
                                                                                                   'the first '
                                                                                                   'afterimage. '
                                                                                                   'Idempotency '
                                                                                                   'of other '
                                                                                                   'inputs, '
                                                                                                   'operations '
                                                                                                   'and '
                                                                                                   'production '
                                                                                                   'environments '
                                                                                                   'remains '
                                                                                                   'UNKNOWN.',
                                                                                    'replay': 'A selected test '
                                                                                              'starts a fresh '
                                                                                              'child to '
                                                                                              'recover '
                                                                                              'prepared or '
                                                                                              'replaced '
                                                                                              'fixture state '
                                                                                              'from a retained '
                                                                                              'journal, and '
                                                                                              'refuses after '
                                                                                              'source or '
                                                                                              'ledger drift. '
                                                                                              'Its fixture '
                                                                                              'transport is '
                                                                                              'substituted; '
                                                                                              'production '
                                                                                              'replay and all '
                                                                                              'other recovery '
                                                                                              'paths remain '
                                                                                              'UNKNOWN.',
                                                                                    'retry_limits': 'A '
                                                                                                    'selected '
                                                                                                    'manifest-review '
                                                                                                    'fixture '
                                                                                                    'repeats '
                                                                                                    'the '
                                                                                                    'operation '
                                                                                                    'once and '
                                                                                                    'expects '
                                                                                                    'no '
                                                                                                    'further '
                                                                                                    'write. No '
                                                                                                    'general '
                                                                                                    'retry '
                                                                                                    'count, '
                                                                                                    'retry '
                                                                                                    'interval '
                                                                                                    'or '
                                                                                                    'liveness '
                                                                                                    'guarantee '
                                                                                                    'is '
                                                                                                    'established; '
                                                                                                    'other '
                                                                                                    'limits '
                                                                                                    'are '
                                                                                                    'UNKNOWN.'}},
 'vstd-test-polish-regressions': {'ACTUATOR-0.1-command-to-effect': {'authority': 'The test supplies an '
                                                                                  'invocation, proposal digest '
                                                                                  'and fixture '
                                                                                  'authority-status digest. '
                                                                                  'The epoch test changes the '
                                                                                  'selected local policy '
                                                                                  'epoch. External '
                                                                                  'authorization remains '
                                                                                  'UNKNOWN.',
                                                                     'commands': 'Issue one selected local '
                                                                                 'invocation, recheck its '
                                                                                 'receipt, and repeat the '
                                                                                 'issuance request.',
                                                                     'effect_domains': 'Local issuance state '
                                                                                       'and returned fixture '
                                                                                       'receipts. External or '
                                                                                       'physical effects '
                                                                                       'remain UNKNOWN.',
                                                                     'targets': "The fixture's temporary "
                                                                                'issuance database and '
                                                                                'selected invocation '
                                                                                'identifier. The absent-target '
                                                                                'test selects a missing '
                                                                                'database path.'},
                                  'ACTUATOR-0.2-response-and-limits': {'limits': 'The concurrency control '
                                                                                 'submits four requests and '
                                                                                 'requires exactly one '
                                                                                 'accepted issuance. Behavior '
                                                                                 'beyond that fixture and '
                                                                                 'workload remains UNKNOWN.',
                                                                       'response': 'The first commit and '
                                                                                   'receipt recheck report '
                                                                                   'PASS. The second issuance '
                                                                                   'for the same invocation '
                                                                                   'fails. A missing database '
                                                                                   'yields UNKNOWN and the '
                                                                                   'path remains absent.',
                                                                       'saturation': 'The injected capacity '
                                                                                     'control returns UNKNOWN '
                                                                                     'with consumption '
                                                                                     'NOT_ESTABLISHED. '
                                                                                     'Throughput or capacity '
                                                                                     'across deployed stores '
                                                                                     'remains UNKNOWN.',
                                                                       'units_and_frames': 'Discrete receipt '
                                                                                           'outcomes, fixture '
                                                                                           'invocation '
                                                                                           'identifiers, and '
                                                                                           'invocation counts '
                                                                                           'within a selected '
                                                                                           'database and '
                                                                                           'policy domain.'},
                                  'ACTUATOR-0.3-feedback-and-interlocks': {'effect_feedback': 'The tests '
                                                                                              'inspect commit '
                                                                                              'and recheck '
                                                                                              'receipt fields, '
                                                                                              'duplicate '
                                                                                              'refusal, and '
                                                                                              'the absence of '
                                                                                              'a file for the '
                                                                                              'missing-target '
                                                                                              'case.',
                                                                           'failure_states': 'Injected '
                                                                                             'interruption at '
                                                                                             'connection '
                                                                                             'yields UNKNOWN '
                                                                                             'with invocation '
                                                                                             'consumption '
                                                                                             'NOT_ESTABLISHED. '
                                                                                             'This exercises a '
                                                                                             'selected entry '
                                                                                             'failure.',
                                                                           'interlocks': 'The selected '
                                                                                         'duplicate invocation '
                                                                                         'is refused, '
                                                                                         'including after the '
                                                                                         'tested epoch change. '
                                                                                         'The selected receipt '
                                                                                         'recheck refuses a '
                                                                                         'different ledger or '
                                                                                         'policy domain. '
                                                                                         'Coverage beyond '
                                                                                         'these cases remains '
                                                                                         'UNKNOWN.',
                                                                           'recovery': 'Read-only recovery '
                                                                                       'returns the original '
                                                                                       'receipt for its '
                                                                                       'matching proposal and '
                                                                                       'refuses a substituted '
                                                                                       'proposal. Recovery '
                                                                                       'after arbitrary '
                                                                                       'interruption points '
                                                                                       'remains UNKNOWN.'},
                                  'CONTROLLER-0.1-feedback-and-authority': {'authority': 'The fixture supplies '
                                                                                         'the selected policy, '
                                                                                         'profile digest and '
                                                                                         'workflow options. '
                                                                                         'Live operator and '
                                                                                         'external authority '
                                                                                         'remain UNKNOWN.',
                                                                            'commands': 'Invoke the workflow '
                                                                                        'with a selected '
                                                                                        'quality profile, then '
                                                                                        'resume or request '
                                                                                        'application and '
                                                                                        'retention with the '
                                                                                        'fixture '
                                                                                        'configuration.',
                                                                            'feedback': 'The tests observe the '
                                                                                        'quality callback, '
                                                                                        'resume identity and '
                                                                                        'reuse fields, final '
                                                                                        'status, bundle field, '
                                                                                        'and selected source '
                                                                                        'bytes.',
                                                                            'objectives': 'Recheck quality on '
                                                                                          'a same-input resume '
                                                                                          'and withhold a '
                                                                                          'retained bundle '
                                                                                          'when the selected '
                                                                                          'source changes '
                                                                                          'during quality '
                                                                                          'checking.'},
                                  'CONTROLLER-0.2-timing-and-stability': {'operating_envelope': 'One selected '
                                                                                                'temporary '
                                                                                                'source file, '
                                                                                                'a pinned '
                                                                                                'quality '
                                                                                                'profile, and '
                                                                                                'controlled '
                                                                                                'resume or '
                                                                                                'during-check '
                                                                                                'drift. Larger '
                                                                                                'or persistent '
                                                                                                'workloads '
                                                                                                'remain '
                                                                                                'UNKNOWN.',
                                                                          'saturation': 'The selected workflow '
                                                                                        'assertions give no '
                                                                                        'queue, throughput, or '
                                                                                        'concurrency bound. '
                                                                                        'These limits remain '
                                                                                        'UNKNOWN.',
                                                                          'stability_assumptions': 'The '
                                                                                                   'unchanged '
                                                                                                   'fixture '
                                                                                                   'checks '
                                                                                                   'identity '
                                                                                                   'matching '
                                                                                                   'and an '
                                                                                                   'empty '
                                                                                                   'reused-stage '
                                                                                                   'list. The '
                                                                                                   'changed '
                                                                                                   'fixture '
                                                                                                   'checks '
                                                                                                   'refusal '
                                                                                                   'despite '
                                                                                                   'the '
                                                                                                   'injected '
                                                                                                   'PASS '
                                                                                                   'report. '
                                                                                                   'General '
                                                                                                   'convergence '
                                                                                                   'remains '
                                                                                                   'UNKNOWN.',
                                                                          'timing': 'The same-input test '
                                                                                    'observes one quality '
                                                                                    'callback on resume. The '
                                                                                    'drift test injects a '
                                                                                    'source edit within that '
                                                                                    'callback. Elapsed-time '
                                                                                    'bounds remain UNKNOWN.'},
                                  'CONTROLLER-0.3-intervention-and-failure': {'arbitration': 'The '
                                                                                             'edited-source '
                                                                                             'test returns '
                                                                                             'FAIL and no '
                                                                                             'bundle despite a '
                                                                                             'callback report '
                                                                                             'of PASS. General '
                                                                                             'arbitration '
                                                                                             'across '
                                                                                             'simultaneous '
                                                                                             'inputs remains '
                                                                                             'UNKNOWN.',
                                                                              'failure_behavior': 'Injected '
                                                                                                  'source '
                                                                                                  'drift '
                                                                                                  'yields '
                                                                                                  'FAIL; '
                                                                                                  'injected '
                                                                                                  'cancellation '
                                                                                                  'yields '
                                                                                                  'UNKNOWN. '
                                                                                                  'These tests '
                                                                                                  'cover the '
                                                                                                  'selected '
                                                                                                  'branches, '
                                                                                                  'and '
                                                                                                  'owner-wide '
                                                                                                  'recovery '
                                                                                                  'remains '
                                                                                                  'UNKNOWN.',
                                                                              'feedback_loss': 'An injected '
                                                                                               'KeyboardInterrupt '
                                                                                               'from the '
                                                                                               'quality '
                                                                                               'callback '
                                                                                               'yields '
                                                                                               'UNKNOWN, no '
                                                                                               'bundle, and a '
                                                                                               'PREPARATION_CANCELLED '
                                                                                               'finding.',
                                                                              'intervention': 'A fresh resume '
                                                                                              'invokes the '
                                                                                              'quality checker '
                                                                                              'again. On '
                                                                                              'injected drift '
                                                                                              'the workflow '
                                                                                              'leaves the '
                                                                                              'changed source '
                                                                                              'bytes in place '
                                                                                              'and withholds '
                                                                                              'the bundle.'},
                                  'MEASUREMENT-0.1-phenomenon-and-method': {'method': 'Tests call selected '
                                                                                      'runtime functions or '
                                                                                      'command-line handlers, '
                                                                                      'inspect returned '
                                                                                      'records or retained '
                                                                                      'bytes, and compare them '
                                                                                      'with explicit '
                                                                                      'assertions. Some paths '
                                                                                      'use real temporary '
                                                                                      'databases, signing '
                                                                                      'backends or Git; other '
                                                                                      'paths deliberately '
                                                                                      'substitute providers or '
                                                                                      'child results. This '
                                                                                      'source review '
                                                                                      'identifies those '
                                                                                      'methods without '
                                                                                      'executing them.',
                                                                            'observation_vs_estimate': 'An '
                                                                                                       'assertion '
                                                                                                       'describes '
                                                                                                       'the '
                                                                                                       'result '
                                                                                                       'required '
                                                                                                       'for '
                                                                                                       'that '
                                                                                                       'selected '
                                                                                                       'invocation. '
                                                                                                       'A '
                                                                                                       'passing '
                                                                                                       'execution '
                                                                                                       'would '
                                                                                                       'support '
                                                                                                       'only '
                                                                                                       'that '
                                                                                                       'observed '
                                                                                                       'case '
                                                                                                       'at its '
                                                                                                       'actual '
                                                                                                       'source '
                                                                                                       'and '
                                                                                                       'runtime '
                                                                                                       'coordinate. '
                                                                                                       'Synthetic '
                                                                                                       'child '
                                                                                                       'records '
                                                                                                       'are '
                                                                                                       'not '
                                                                                                       'observed '
                                                                                                       'child '
                                                                                                       'execution; '
                                                                                                       'an '
                                                                                                       'integrity '
                                                                                                       'PASS '
                                                                                                       'can '
                                                                                                       'coexist '
                                                                                                       'with '
                                                                                                       'project '
                                                                                                       'UNKNOWN, '
                                                                                                       'and an '
                                                                                                       'authority '
                                                                                                       'PASS '
                                                                                                       'can '
                                                                                                       'retain '
                                                                                                       'polished=False.',
                                                                            'phenomenon': 'The selected tests '
                                                                                          'inspect '
                                                                                          'computational '
                                                                                          'results: status and '
                                                                                          'reason fields, '
                                                                                          'exact byte and '
                                                                                          'digest equality, '
                                                                                          'selected case and '
                                                                                          'requirement '
                                                                                          'membership, local '
                                                                                          'invocation '
                                                                                          'consumption, and '
                                                                                          'refusal precedence. '
                                                                                          'These observations '
                                                                                          'concern the invoked '
                                                                                          'fixture mechanism; '
                                                                                          'they are not '
                                                                                          'measurements of '
                                                                                          'package-wide '
                                                                                          'conformance, '
                                                                                          'physical behavior, '
                                                                                          'or release '
                                                                                          'readiness.',
                                                                            'source': 'Inputs include authored '
                                                                                      'fixture values, '
                                                                                      'selected repository and '
                                                                                      'temporary files, '
                                                                                      'imported providers, '
                                                                                      'supplied policy and '
                                                                                      'clock values, and '
                                                                                      'subprocess results. '
                                                                                      'Some Git helpers '
                                                                                      'inherit process state; '
                                                                                      'separate tests exercise '
                                                                                      'selected environment '
                                                                                      'isolation. Complete '
                                                                                      'hermeticity of every '
                                                                                      'invocation across the '
                                                                                      '71 owned test files '
                                                                                      'remains UNKNOWN.'},
                                  'MEASUREMENT-0.2-units-time-and-uncertainty': {'arrival_time': 'Calls, '
                                                                                                 'returned '
                                                                                                 'records and '
                                                                                                 'recovery '
                                                                                                 'queries have '
                                                                                                 'the local '
                                                                                                 'sequencing '
                                                                                                 'written in '
                                                                                                 'each test. '
                                                                                                 'The '
                                                                                                 'concurrent '
                                                                                                 'ledger test '
                                                                                                 'checks an '
                                                                                                 'at-most-one '
                                                                                                 'commit '
                                                                                                 'result, not '
                                                                                                 'a total '
                                                                                                 'arrival '
                                                                                                 'order. No '
                                                                                                 'shared '
                                                                                                 'arrival '
                                                                                                 'timestamp or '
                                                                                                 'cross-process '
                                                                                                 'delivery '
                                                                                                 'latency is '
                                                                                                 'established '
                                                                                                 'for the '
                                                                                                 'owner.',
                                                                                 'observation_time': 'Authority '
                                                                                                     'and '
                                                                                                     'commit '
                                                                                                     'tests '
                                                                                                     'supply '
                                                                                                     'explicit '
                                                                                                     'evaluation, '
                                                                                                     'issue, '
                                                                                                     'expiry '
                                                                                                     'and '
                                                                                                     'commit '
                                                                                                     'integers; '
                                                                                                     'timeout '
                                                                                                     'tests '
                                                                                                     'select a '
                                                                                                     'duration '
                                                                                                     'or '
                                                                                                     'inject '
                                                                                                     'expiration. '
                                                                                                     'These '
                                                                                                     'values '
                                                                                                     'test the '
                                                                                                     'selected '
                                                                                                     'temporal '
                                                                                                     'rules. '
                                                                                                     'This '
                                                                                                     'source '
                                                                                                     'review '
                                                                                                     'observes '
                                                                                                     'no real '
                                                                                                     'execution '
                                                                                                     'timestamp '
                                                                                                     'and '
                                                                                                     'establishes '
                                                                                                     'no clock '
                                                                                                     'accuracy '
                                                                                                     'or '
                                                                                                     'liveness '
                                                                                                     'guarantee.',
                                                                                 'reference_frame': 'Each '
                                                                                                    'assertion '
                                                                                                    'is '
                                                                                                    'relative '
                                                                                                    'to its '
                                                                                                    'selected '
                                                                                                    'fixture '
                                                                                                    'root, '
                                                                                                    'source '
                                                                                                    'and '
                                                                                                    'provider '
                                                                                                    'bytes, '
                                                                                                    'retained '
                                                                                                    'record, '
                                                                                                    'runtime, '
                                                                                                    'policy '
                                                                                                    'domain '
                                                                                                    'and '
                                                                                                    'invocation. '
                                                                                                    'Local '
                                                                                                    'fixtures '
                                                                                                    'and '
                                                                                                    'supplied '
                                                                                                    'observations '
                                                                                                    'do not '
                                                                                                    'establish '
                                                                                                    'a common '
                                                                                                    'frame '
                                                                                                    'across '
                                                                                                    'machines, '
                                                                                                    'runs, or '
                                                                                                    'unrelated '
                                                                                                    'package '
                                                                                                    'assessments.',
                                                                                 'uncertainty': 'Source '
                                                                                                'inspection '
                                                                                                'alone leaves '
                                                                                                'actual '
                                                                                                'execution, '
                                                                                                'platform fit '
                                                                                                'and complete '
                                                                                                'suite outcome '
                                                                                                'UNKNOWN. '
                                                                                                'Tests '
                                                                                                'expressly '
                                                                                                'distinguish '
                                                                                                'missing or '
                                                                                                'exhausted '
                                                                                                'observation '
                                                                                                'from '
                                                                                                'demonstrated '
                                                                                                'contradiction, '
                                                                                                'and report '
                                                                                                'integrity '
                                                                                                'from project '
                                                                                                'validity. No '
                                                                                                'uncertainty '
                                                                                                'bound for '
                                                                                                'unobserved '
                                                                                                'external or '
                                                                                                'physical '
                                                                                                'behavior is '
                                                                                                'inferred.',
                                                                                 'units': 'Input and output '
                                                                                          'capacities count '
                                                                                          'encoded bytes; '
                                                                                          'file, case, '
                                                                                          'requirement, '
                                                                                          'objective and '
                                                                                          'invocation counts '
                                                                                          'are dimensionless '
                                                                                          'integers. Digests, '
                                                                                          'statuses and '
                                                                                          'identifiers are '
                                                                                          'categorical values. '
                                                                                          'Explicit timeout '
                                                                                          'and age fields use '
                                                                                          'seconds where named '
                                                                                          'by the source; '
                                                                                          'supplied clock '
                                                                                          'integers retain '
                                                                                          'their selected '
                                                                                          'contract meaning '
                                                                                          'and are not newly '
                                                                                          'measured physical '
                                                                                          'time.'},
                                  'MEASUREMENT-0.3-validity-and-missingness': {'freshness': 'Selected tests '
                                                                                            'compare current '
                                                                                            'source or '
                                                                                            'mechanism '
                                                                                            'commitments and '
                                                                                            'exercise '
                                                                                            'mutations, stale '
                                                                                            'mechanisms and '
                                                                                            'policy epochs. A '
                                                                                            'stale mechanism '
                                                                                            'can prevent '
                                                                                            'current '
                                                                                            'comparison '
                                                                                            'without erasing '
                                                                                            'an independently '
                                                                                            'visible '
                                                                                            'contradiction. No '
                                                                                            'timestamp alone '
                                                                                            'renews an old '
                                                                                            'source or test '
                                                                                            'result.',
                                                                               'missingness': 'Tests distinguish demonstrated contradiction as FAIL from selected unavailable source, absent commit, timeout or capacity exhaustion as UNKNOWN. The selected test rejects a simulated zero-exit result with neither a test trace nor a JUnit report. An explicit optional-dependency skip leaves that execution unobserved.',
                                                                               'provenance': 'The declaration '
                                                                                             'is bound to the '
                                                                                             'complete 71-path '
                                                                                             'source evidence '
                                                                                             'set. Within '
                                                                                             'tests, '
                                                                                             'provenance is '
                                                                                             'explicitly '
                                                                                             'represented by '
                                                                                             'selected roots, '
                                                                                             'source and '
                                                                                             'record digests, '
                                                                                             'policy and '
                                                                                             'invocation '
                                                                                             'identities, and '
                                                                                             'retained '
                                                                                             'execution '
                                                                                             'evidence. Copied '
                                                                                             'or synthetic '
                                                                                             'evidence retains '
                                                                                             'that narrower '
                                                                                             'origin; this '
                                                                                             'review does not '
                                                                                             'authenticate a '
                                                                                             'test execution.',
                                                                               'validity': 'The selected '
                                                                                           'assertions compare '
                                                                                           'exact records, '
                                                                                           'bytes, digests, '
                                                                                           'memberships and '
                                                                                           'reason codes under '
                                                                                           'their fixture '
                                                                                           'inputs. Known '
                                                                                           'malformed or '
                                                                                           'substituted '
                                                                                           'evidence is '
                                                                                           'rejected in named '
                                                                                           'cases. That '
                                                                                           'source-defined '
                                                                                           'validity boundary '
                                                                                           'does not establish '
                                                                                           'semantic '
                                                                                           'correctness of all '
                                                                                           'imported '
                                                                                           'mechanisms or the '
                                                                                           'whole package.'},
                                  'POLICY-0.1-rules-and-precedence': {'decision_inputs': 'Decisions use exact '
                                                                                         'fixture bytes, '
                                                                                         'separately selected '
                                                                                         'digests and '
                                                                                         'policies, requested '
                                                                                         'scopes and limits, '
                                                                                         'current mechanism '
                                                                                         'observations, '
                                                                                         'supplied times and '
                                                                                         'local ledger state. '
                                                                                         'Imported backends, '
                                                                                         'repository state and '
                                                                                         'some ambient Git '
                                                                                         'settings can affect '
                                                                                         'execution; universal '
                                                                                         'input closure '
                                                                                         'remains UNKNOWN.',
                                                                      'defaults': 'The tests demand exact '
                                                                                  'PASS, FAIL, UNKNOWN, '
                                                                                  'NOT_RUN, raised-error or '
                                                                                  'skip behavior for the '
                                                                                  'selected branch. Missing '
                                                                                  'observation is not '
                                                                                  'automatically a refutation, '
                                                                                  'and a positive preparation '
                                                                                  'or integrity result is not '
                                                                                  'automatically polish. No '
                                                                                  'owner-wide success default '
                                                                                  'is inferred.',
                                                                      'precedence': 'Named cases require '
                                                                                    'external-inventory '
                                                                                    'authentication before '
                                                                                    'capacity-dependent '
                                                                                    'interpretation, admitted '
                                                                                    'tier-set comparison '
                                                                                    'before replay, and '
                                                                                    'refresh preflight before '
                                                                                    'stale assessment. '
                                                                                    'Independently visible '
                                                                                    'contradictions can '
                                                                                    'outrank later '
                                                                                    'unavailability. These are '
                                                                                    'separate source-specific '
                                                                                    'orders, not one universal '
                                                                                    'ordering for every test '
                                                                                    'or native path.',
                                                                      'scope': 'These 71 source files specify '
                                                                               'regression conditions for tier '
                                                                               'progression, package polish, '
                                                                               'capacity, authority and '
                                                                               'replay. Their local rules '
                                                                               'select fixture inputs, '
                                                                               'expected outcomes and failure '
                                                                               'ordering. They do not '
                                                                               'authorize publication or '
                                                                               'establish that the current '
                                                                               'package passes the selected '
                                                                               'tiers.'},
                                  'POLICY-0.2-authority-and-exceptions': {'activation': 'A test runs only when '
                                                                                        'selected by the test '
                                                                                        'runner and its '
                                                                                        'fixtures and '
                                                                                        'dependencies are '
                                                                                        'available. Workflow '
                                                                                        'stages and authority '
                                                                                        'contexts are selected '
                                                                                        'explicitly inside '
                                                                                        'particular fixtures. '
                                                                                        'A stored declaration, '
                                                                                        'unexecuted test, '
                                                                                        'skip, or blocked '
                                                                                        'refresh does not '
                                                                                        'activate '
                                                                                        'package-level polish '
                                                                                        'or a publication '
                                                                                        'operation.',
                                                                          'authority': 'Tests explicitly '
                                                                                       'select policy bytes '
                                                                                       'and digests, signing '
                                                                                       'keys, contexts, scopes '
                                                                                       'and local ledger '
                                                                                       'domains; selected '
                                                                                       'positive checks still '
                                                                                       'deny package polish or '
                                                                                       'public consumption '
                                                                                       'authority. Fixture '
                                                                                       'signatures and '
                                                                                       'assertions grant no '
                                                                                       'real operator, legal, '
                                                                                       'financial, physical or '
                                                                                       'release authority.',
                                                                          'exceptions': 'Exception paths '
                                                                                        'include deliberate '
                                                                                        'provider '
                                                                                        'substitutions, '
                                                                                        'bounded resource '
                                                                                        'exhaustion, '
                                                                                        'unavailable '
                                                                                        'observations and '
                                                                                        'explicitly absent '
                                                                                        'optional '
                                                                                        'dependencies. They '
                                                                                        'must retain the '
                                                                                        'asserted refusal, '
                                                                                        'UNKNOWN or skip '
                                                                                        'status for that case. '
                                                                                        'They are not waivers '
                                                                                        'permitting an '
                                                                                        'unobserved PASS or '
                                                                                        'omitted required '
                                                                                        'evidence.',
                                                                          'revisions': 'The selected test '
                                                                                       'advances the epoch and '
                                                                                       'refuses the previously '
                                                                                       'consumed invocation. '
                                                                                       'Broader epoch and '
                                                                                       'ledger behavior '
                                                                                       'remains UNKNOWN.'},
                                  'POLICY-0.3-enforcement-and-decisions': {'bypass_handling': 'Named '
                                                                                              'adversaries '
                                                                                              'substitute or '
                                                                                              'reseal '
                                                                                              'evidence, alter '
                                                                                              'action or '
                                                                                              'policy scope, '
                                                                                              'disable a '
                                                                                              'selected '
                                                                                              'quality stage, '
                                                                                              'or attempt '
                                                                                              'downstream work '
                                                                                              'before '
                                                                                              'admission. The '
                                                                                              'asserted '
                                                                                              'response is '
                                                                                              'refusal or the '
                                                                                              'case-specific '
                                                                                              'UNKNOWN/NOT_RUN '
                                                                                              'result; these '
                                                                                              'tests do not '
                                                                                              'establish '
                                                                                              'resistance to '
                                                                                              'every possible '
                                                                                              'bypass.',
                                                                           'decision_evidence': 'Selected '
                                                                                                'evidence '
                                                                                                'consists of '
                                                                                                'returned '
                                                                                                'structured '
                                                                                                'records, '
                                                                                                'exact byte '
                                                                                                'and digest '
                                                                                                'comparisons, '
                                                                                                'case or '
                                                                                                'requirement '
                                                                                                'membership, '
                                                                                                'call '
                                                                                                'observations, '
                                                                                                'and local '
                                                                                                'ledger commit '
                                                                                                'or recovery '
                                                                                                'records. '
                                                                                                'Transport '
                                                                                                'tests also '
                                                                                                'create '
                                                                                                'synthetic '
                                                                                                'traces and '
                                                                                                'JUnit files; '
                                                                                                'those remain '
                                                                                                'test doubles '
                                                                                                'and cannot '
                                                                                                'authenticate '
                                                                                                'genuine '
                                                                                                'execution.',
                                                                           'enforcement_points': 'Assertions '
                                                                                                 'inspect '
                                                                                                 'selected '
                                                                                                 'runtime '
                                                                                                 'returns and '
                                                                                                 'exact reason '
                                                                                                 'fields; '
                                                                                                 'guarded test '
                                                                                                 'doubles '
                                                                                                 'forbid '
                                                                                                 'downstream '
                                                                                                 'parsing, '
                                                                                                 'construction, '
                                                                                                 'replay or '
                                                                                                 'assessment '
                                                                                                 'before their '
                                                                                                 'admission '
                                                                                                 'point. Real '
                                                                                                 'fixture '
                                                                                                 'calls '
                                                                                                 'additionally '
                                                                                                 'exercise '
                                                                                                 'local ledger '
                                                                                                 'and '
                                                                                                 'signature '
                                                                                                 'checks. An '
                                                                                                 'expected '
                                                                                                 'exception or '
                                                                                                 'assertion is '
                                                                                                 'evidence of '
                                                                                                 'the '
                                                                                                 'specified '
                                                                                                 'test '
                                                                                                 'contract, '
                                                                                                 'not a proven '
                                                                                                 'universal '
                                                                                                 'enforcement '
                                                                                                 'boundary.',
                                                                           'unavailable_behavior': 'Known '
                                                                                                   'contradictions '
                                                                                                   'remain '
                                                                                                   'refusals '
                                                                                                   'even when '
                                                                                                   'later '
                                                                                                   'observation '
                                                                                                   'is '
                                                                                                   'unavailable; '
                                                                                                   'otherwise '
                                                                                                   'selected '
                                                                                                   'source, '
                                                                                                   'storage or '
                                                                                                   'resource '
                                                                                                   'outages '
                                                                                                   'can remain '
                                                                                                   'UNKNOWN. A '
                                                                                                   'missing '
                                                                                                   'optional '
                                                                                                   'backend '
                                                                                                   'can skip '
                                                                                                   'its '
                                                                                                   'dependent '
                                                                                                   'test. No '
                                                                                                   'unavailable '
                                                                                                   'path may '
                                                                                                   'be '
                                                                                                   'reported '
                                                                                                   'by this '
                                                                                                   'source '
                                                                                                   'review as '
                                                                                                   'an '
                                                                                                   'observed '
                                                                                                   'successful '
                                                                                                   'execution.'},
                                  'PROTOCOL-0.1-participants-and-states': {'participants': 'The replay '
                                                                                           'verifier and a '
                                                                                           'substituted child '
                                                                                           'that returns '
                                                                                           'process results '
                                                                                           'and fixture trace '
                                                                                           'and test-report '
                                                                                           'records. A '
                                                                                           'separate test '
                                                                                           'inspects the Git '
                                                                                           'launch adapter.',
                                                                           'roles': 'The replay verifier '
                                                                                    'selects a test, reads its '
                                                                                    'returned records and '
                                                                                    'evaluates binding. The '
                                                                                    'substituted child '
                                                                                    'supplies the selected '
                                                                                    'responses.',
                                                                           'states': 'The exercised cases '
                                                                                     'include an apparently '
                                                                                     'successful process with '
                                                                                     'a mismatched '
                                                                                     'selected-test response, '
                                                                                     'a zero exit with missing '
                                                                                     'records, and bounded '
                                                                                     'unavailable output.',
                                                                           'transitions': 'The first two cases '
                                                                                          'yield FAIL after '
                                                                                          'the selected '
                                                                                          'response checks. '
                                                                                          'The injected output '
                                                                                          'overflow and '
                                                                                          'timeout yield '
                                                                                          'UNKNOWN.'},
                                  'PROTOCOL-0.2-ordering-and-replay': {'compatibility': 'The cited controls '
                                                                                        'use the current '
                                                                                        'replay fixture format '
                                                                                        'and local Git launch '
                                                                                        'adapter. '
                                                                                        'External-version '
                                                                                        'compatibility remains '
                                                                                        'UNKNOWN.',
                                                                       'message_authority': 'Process exit zero '
                                                                                            'alone supplies no '
                                                                                            'replay clearance. '
                                                                                            'The test requires '
                                                                                            'matching '
                                                                                            'selected-test '
                                                                                            'evidence and '
                                                                                            'checks '
                                                                                            'invalidators when '
                                                                                            'a different test '
                                                                                            'supplies the '
                                                                                            'green result.',
                                                                       'ordering': 'The fixtures provide '
                                                                                   'launch outcomes and then '
                                                                                   'replay evaluation. The Git '
                                                                                   'launch test inspects its '
                                                                                   'argument vector, working '
                                                                                   'directory and filtered '
                                                                                   'environment. Cross-process '
                                                                                   'ordering guarantees remain '
                                                                                   'UNKNOWN.',
                                                                       'replay': 'The selected replay route '
                                                                                 'refuses a green but '
                                                                                 'unselected test result and '
                                                                                 'refuses a run with no trace '
                                                                                 'or test report. Full '
                                                                                 'evidence interchange remains '
                                                                                 'UNKNOWN.'},
                                  'PROTOCOL-0.3-failures-and-progress': {'failure_assumptions': 'The fixtures '
                                                                                                'simulate an '
                                                                                                'unselected '
                                                                                                'green result, '
                                                                                                'missing '
                                                                                                'records, '
                                                                                                'excess output '
                                                                                                'and '
                                                                                                'subprocess '
                                                                                                'timeout.',
                                                                         'liveness': 'The fixtures establish '
                                                                                     'selected return paths. '
                                                                                     'Completion under '
                                                                                     'arbitrary child behavior '
                                                                                     'remains UNKNOWN.',
                                                                         'recovery': 'The cited fixtures test '
                                                                                     'classification of the '
                                                                                     'selected faults. '
                                                                                     'Successful recovery and '
                                                                                     'progress after these '
                                                                                     'faults remain UNKNOWN.',
                                                                         'safety': 'The tests require the '
                                                                                   'mismatched selection and '
                                                                                   'missing records to fail. '
                                                                                   'The former asserts no PASS '
                                                                                   'membership. The timeout '
                                                                                   'and overflow are UNKNOWN.'},
                                  'SENSOR-0.1-acquisition-and-observations': {'acquisition': 'The replay tests '
                                                                                             'substitute the '
                                                                                             'child launch and '
                                                                                             'inject output or '
                                                                                             'timeout at the '
                                                                                             'process-call '
                                                                                             'boundary. A '
                                                                                             'separate fixture '
                                                                                             'reads a real '
                                                                                             'local Git '
                                                                                             'revision and '
                                                                                             'tracked path '
                                                                                             'list.',
                                                                              'deployment': 'Temporary test '
                                                                                            'fixtures and the '
                                                                                            'local Git '
                                                                                            'executable in the '
                                                                                            'repository-identity '
                                                                                            'control. '
                                                                                            'Production '
                                                                                            'deployment and '
                                                                                            'child-internal '
                                                                                            'observation '
                                                                                            'remain UNKNOWN.',
                                                                              'measurements': 'Bytes written '
                                                                                              'to the '
                                                                                              'substituted '
                                                                                              'process output, '
                                                                                              'categorical '
                                                                                              'receipt '
                                                                                              'outcomes and '
                                                                                              'invalidators, '
                                                                                              'and revision '
                                                                                              'and path '
                                                                                              'identifiers.',
                                                                              'phenomena': 'The selected '
                                                                                           'process output '
                                                                                           'capacity and '
                                                                                           'timeout outcomes, '
                                                                                           'and repository '
                                                                                           'identity under '
                                                                                           'selected ambient '
                                                                                           'Git directory, '
                                                                                           'worktree, and '
                                                                                           'index settings.'},
                                  'SENSOR-0.2-calibration-and-envelope': {'calibration_applicability': 'Selected fixtures inspect digital output limits, a simulated timeout, injected source drift and local Git identity. Calibration applicability for the full owner remains UNKNOWN.',
                                                                          'calibration_evidence': 'A substituted output producer writes one byte above the configured cap. A separate fixture compares the selected revision and tracked paths against local Git output. Independently traceable calibration remains UNKNOWN.',
                                                                          'drift': 'A substituted replay changes selected source and the test expects FAIL with SELECTED_SOURCE_STALE_AFTER_REPLAY. Coverage of other drift and concurrent or production replay remains UNKNOWN.',
                                                                          'operating_range': 'The selected cases exercise substituted output overflow, a simulated timeout and two local Git repositories. General runtime, timing and environmental ranges remain UNKNOWN.'},
                                  'SENSOR-0.3-sampling-and-faults': {'fault_detection': 'Injected overflow and '
                                                                                        'timeout yield UNKNOWN '
                                                                                        'with their respective '
                                                                                        'capacity or time '
                                                                                        'invalidator. Git '
                                                                                        'identity remains '
                                                                                        'scoped to the '
                                                                                        'selected fixture '
                                                                                        'despite the injected '
                                                                                        'redirectors.',
                                                                     'latency': 'The substituted process '
                                                                                'raises TimeoutExpired using '
                                                                                'the passed timeout. Actual '
                                                                                'process and reporting latency '
                                                                                'remain UNKNOWN.',
                                                                     'recovery': 'The cited timeout and '
                                                                                 'overflow cases assert '
                                                                                 'bounded UNKNOWN; a '
                                                                                 'successful follow-up after '
                                                                                 'either injected fault '
                                                                                 'remains UNKNOWN.',
                                                                     'sampling': 'The cited tests inspect the '
                                                                                 'result of each selected '
                                                                                 'invocation. A recurring '
                                                                                 'sampling schedule remains '
                                                                                 'UNKNOWN.'},
                                  'TRANSACTION-0.1-effects-and-authority': {'authorization': 'Fixture code '
                                                                                             'explicitly '
                                                                                             'selects the '
                                                                                             'action, policy, '
                                                                                             'scope and local '
                                                                                             'ledger inputs '
                                                                                             'used by each '
                                                                                             'operation. '
                                                                                             'Positive test '
                                                                                             'authority and '
                                                                                             'local '
                                                                                             'consumption '
                                                                                             'checks remain '
                                                                                             'distinct from '
                                                                                             'real operator '
                                                                                             'authority and '
                                                                                             'package polish. '
                                                                                             'Source review '
                                                                                             'and test '
                                                                                             'selection do not '
                                                                                             'themselves '
                                                                                             'authorize '
                                                                                             'external '
                                                                                             'publication, '
                                                                                             'financial '
                                                                                             'effects or '
                                                                                             'access beyond '
                                                                                             'the fixture.',
                                                                            'effects': 'Selected tests create '
                                                                                       'and modify local '
                                                                                       'fixture files and '
                                                                                       'repositories, invoke '
                                                                                       'command-line handlers '
                                                                                       'and subprocesses, '
                                                                                       'provision and consume '
                                                                                       'a temporary issuance '
                                                                                       'ledger, and substitute '
                                                                                       'process or provider '
                                                                                       'state for adversaries. '
                                                                                       'These are '
                                                                                       'source-defined local '
                                                                                       'test effects; this '
                                                                                       'review executes none '
                                                                                       'of them and '
                                                                                       'establishes no remote '
                                                                                       'publication or '
                                                                                       'production effect.',
                                                                            'preconditions': 'Selected tests '
                                                                                             'use explicitly '
                                                                                             'prepared local '
                                                                                             'inputs and some '
                                                                                             'Git commands '
                                                                                             'inherit ambient '
                                                                                             'process state. '
                                                                                             'Separate '
                                                                                             'isolation tests '
                                                                                             'filter or vary '
                                                                                             'selected Git '
                                                                                             'variables. A '
                                                                                             'closed input '
                                                                                             'boundary for '
                                                                                             'every test '
                                                                                             'invocation '
                                                                                             'remains '
                                                                                             'unestablished.',
                                                                            'resources': 'Resources include '
                                                                                         'selected repository '
                                                                                         'and temporary paths, '
                                                                                         'Git processes, '
                                                                                         'imported providers '
                                                                                         'and optional signing '
                                                                                         'backends, structured '
                                                                                         'evidence bytes, '
                                                                                         'explicit capacity '
                                                                                         'bounds, and the '
                                                                                         'chosen local '
                                                                                         'issuance database. '
                                                                                         'Resource and '
                                                                                         'environment '
                                                                                         'selection varies by '
                                                                                         'test; a uniform '
                                                                                         'closed resource '
                                                                                         'boundary is not '
                                                                                         'established.'},
                                  'TRANSACTION-0.2-commit-and-failure': {'abort': 'Named negative cases reject '
                                                                                  'altered proposals, wrong '
                                                                                  'ledger or policy domains, '
                                                                                  'over-bound inputs and stale '
                                                                                  'authority before the '
                                                                                  'prohibited selected effect. '
                                                                                  'Missing database checks '
                                                                                  'require no new database; '
                                                                                  'connection interruption is '
                                                                                  'injected as an uncertain '
                                                                                  'result. No blanket rollback '
                                                                                  'guarantee is established '
                                                                                  'across all test operations.',
                                                                         'commit': 'The issuance-ledger tests '
                                                                                   'distinguish committing an '
                                                                                   'exact invocation to a '
                                                                                   'temporary database from '
                                                                                   'replaying or recovering '
                                                                                   'its retained receipt. '
                                                                                   'File-producing workflow '
                                                                                   'tests inspect their '
                                                                                   'selected local output. An '
                                                                                   'ordinary successful '
                                                                                   'return, preparation PASS, '
                                                                                   'or integrity PASS is not '
                                                                                   'by itself a transaction '
                                                                                   'commit or publication.',
                                                                         'finality': 'The selected recovery '
                                                                                     'returns the retained '
                                                                                     'local receipt for its '
                                                                                     'matching proposal, '
                                                                                     'invocation and ledger '
                                                                                     'and policy selection. '
                                                                                     'The selected duplicate '
                                                                                     'commit is refused. '
                                                                                     'Recovery under other '
                                                                                     'selections and '
                                                                                     'package-wide or external '
                                                                                     'finality remain UNKNOWN.',
                                                                         'partial_failure': 'Selected tests '
                                                                                            'preserve known '
                                                                                            'contradictions '
                                                                                            'while '
                                                                                            'representing '
                                                                                            'unobserved or '
                                                                                            'exhausted work as '
                                                                                            'UNKNOWN or '
                                                                                            'NOT_RUN. The '
                                                                                            'ledger '
                                                                                            'interruption '
                                                                                            'controls inject '
                                                                                            'failure at '
                                                                                            'connection '
                                                                                            'acquisition; they '
                                                                                            'do not prove '
                                                                                            'every crash '
                                                                                            'boundary. Partial '
                                                                                            'fixture files or '
                                                                                            'child records '
                                                                                            'alone cannot '
                                                                                            'establish '
                                                                                            'completed work.'},
                                  'TRANSACTION-0.3-retry-and-replay': {'duplicate_detection': 'The local '
                                                                                              'issuance tests '
                                                                                              'bind duplicate '
                                                                                              'detection to '
                                                                                              'the chosen '
                                                                                              'ledger/domain, '
                                                                                              'exact '
                                                                                              'invocation '
                                                                                              'identity and '
                                                                                              'proposal '
                                                                                              'commitments. '
                                                                                              'Rehashed '
                                                                                              'receipt '
                                                                                              'substitution '
                                                                                              'and changed '
                                                                                              'proposals are '
                                                                                              'rejected. Four '
                                                                                              'concurrent '
                                                                                              'attempts for '
                                                                                              'one selected '
                                                                                              'invocation must '
                                                                                              'yield exactly '
                                                                                              'one successful '
                                                                                              'commit in the '
                                                                                              'asserted '
                                                                                              'fixture case.',
                                                                       'idempotency': 'Read-only recheck and '
                                                                                      'recovery are tested to '
                                                                                      'reproduce the retained '
                                                                                      'exact commit without '
                                                                                      'consuming again; '
                                                                                      'calling commit again is '
                                                                                      'a refusal, not a second '
                                                                                      'idempotent success. '
                                                                                      'Workflow record replay '
                                                                                      'likewise requires '
                                                                                      'separately selected '
                                                                                      'contract bytes. No '
                                                                                      'uniform idempotency '
                                                                                      'guarantee is inferred '
                                                                                      'for all files, '
                                                                                      'subprocesses or test '
                                                                                      'helpers.',
                                                                       'replay': 'Replay revalidates the '
                                                                                 'selected current inputs and '
                                                                                 'mechanism commitments or '
                                                                                 'retrieves the exact local '
                                                                                 'commit under its ledger '
                                                                                 'selection. Changed scope, '
                                                                                 'proposal, source or missing '
                                                                                 'observations can refuse or '
                                                                                 'remain UNKNOWN, and a '
                                                                                 'retained positive cannot '
                                                                                 'erase those conditions. '
                                                                                 'Replay does not grant '
                                                                                 'publication or package-wide '
                                                                                 'polish.',
                                                                       'retry_limits': 'Each selected repeated '
                                                                                       'call remains subject '
                                                                                       'to the explicit local '
                                                                                       'source, invocation, '
                                                                                       'capacity and policy '
                                                                                       'checks. A known '
                                                                                       'consumed invocation is '
                                                                                       'rejected even when '
                                                                                       'storage capacity is '
                                                                                       'exhausted; an '
                                                                                       'unconsumed invocation '
                                                                                       'may be retried after '
                                                                                       'the injected capacity '
                                                                                       'failure is removed. No '
                                                                                       'general retry count or '
                                                                                       'liveness promise is '
                                                                                       'specified for the '
                                                                                       'whole owner.'}}}


def _declarations(
    spec: SemanticOwnershipSpec,
    review: _shared._Review,
) -> dict[str, dict[str, str]]:
    """Fill every live field and bind its prose to this exact source owner."""
    result: dict[str, dict[str, str]] = {}
    basis = _declaration_basis(spec)
    source_fields = {}
    if spec.object_id == _VERIFICATION_WORKFLOW:
        source_fields = _verification_workflow_declarations()
    elif spec.object_id == _MANIFEST_MIGRATION_CONTROLLER:
        source_fields = _manifest_migration_ledger_declarations()
    for kind in review.applicable:
        try:
            selected = _DECLARATION_BUILDERS[kind](review.profile)
        except KeyError as exc:
            raise AssertionError("missing declaration builder for " + kind) from exc
        overlap = set(result).intersection(selected)
        if overlap:
            raise AssertionError(
                "duplicate declaration ids: " + ", ".join(sorted(overlap))
            )
        result.update(
            {
                obligation_id: {
                    field: basis + " Field declaration: " + value
                    for field, value in source_fields.get(obligation_id, fields).items()
                }
                for obligation_id, fields in selected.items()
            }
        )
    for obligation_id, fields in _TEST_OWNER_DECLARATION_FIELDS.get(spec.object_id, {}).items():
        if result[obligation_id].keys() != fields.keys():
            raise AssertionError("test owner declaration field set differs " + obligation_id)
        result[obligation_id] = {
            field: basis + " Field declaration: " + value for field, value in fields.items()
        }
    if spec.object_id == 'vstd-test-runtime-execution-regressions':
        result['MEASUREMENT-0.1-phenomenon-and-method']['source'] = (
            basis + " Field declaration: "
            + 'Selected tests use constructed values, retained fixture records, installed provider bytes and child-process observations. Some child launches inherit process environment. Complete input selection and hermeticity remain UNKNOWN.'
        )
        result['POLICY-0.1-rules-and-precedence']['decision_inputs'] = (
            basis + " Field declaration: "
            + 'Assertions compare explicitly selected inputs, status/result fields, source bindings and observed local state. Some runtime and process-environment dependencies are inherited; this declaration does not prove every decision input is closed or current.'
        )
        result['TRANSACTION-0.1-effects-and-authority']['preconditions'] = (
            basis + " Field declaration: "
            + 'Each test prepares its selected local resources and inputs and checks the stated commit/refusal boundary. Some subprocess calls inherit their environment. Complete environment selection, source continuity and all external effects require separate checks.'
        )
    return result


def _union_failure(
    partition: tuple[SemanticOwnershipSpec, ...],
    local: tuple[SemanticOwnershipSpec, ...],
    central: tuple[SemanticOwnershipSpec, ...],
) -> str | None:
    """Return the first way partition and local rows fail to tile the central catalog."""
    members = (*partition, *local)
    ids = [spec.object_id for spec in members]
    if len(ids) != len(set(ids)):
        return "object identifier is duplicated across partition and local catalogs"
    by_id = {spec.object_id: spec for spec in central}
    if len(by_id) != len(central):
        return "central ownership catalog repeats an object identifier"
    if set(ids) != set(by_id):
        return "partition and local catalogs omit or add central ownership objects"
    if any(by_id[spec.object_id] != spec for spec in members):
        return "partition or local object differs from its central ownership spec"
    paths = [path for spec in members for path in spec.owned_paths]
    if len(paths) != len(set(paths)):
        return "source path is owned by more than one object"
    return None


def _refutation_coverage_failure(
    object_ids: list[str],
    refuted: list[str],
    pending: list[str],
) -> str | None:
    """Return the first way literal refutations and pending objects fail to cover objects."""
    if len(set(refuted)) != len(refuted) or len(set(pending)) != len(pending):
        return "duplicate object identifier in refutation or pending catalog"
    if set(refuted) & set(pending):
        return "object is both literally refuted and pending"
    if set(refuted) | set(pending) != set(object_ids):
        return "partition object lacks an explicit refutation or pending status"
    return None


def _catalog_check() -> None:
    if len(PARTITION_SPECS) != 320 or len(_SPECS) != 320:
        raise AssertionError("partition review object denominator differs")
    reviewed_owner_ids = tuple(spec.object_id for spec in _ownership.REVIEWED_RETAINED_OWNER_SPECS)
    if (len(reviewed_owner_ids) != 19 or len(set(reviewed_owner_ids)) != 19
            or set(reviewed_owner_ids) != (_CURRENT_OWNER_HANDOFF_IDS | _SECOND_OWNER_HANDOFF_IDS | _IDENTITY_OWNER_HANDOFF_IDS | _FINITE9_OWNER_HANDOFF_IDS | _ENVIRONMENT_OWNER_HANDOFF_IDS | _GRAPH_OWNER_HANDOFF_IDS | _HARNESS_OWNER_HANDOFF_IDS)):
        raise AssertionError("reviewed owner handoff identities differ")
    local_ids = tuple(spec.object_id for spec in _LOCAL_OWNERSHIP_SPECS)
    if (len(_FIRST_COHORT_LOCAL_OBJECT_IDS) != 128 or len(_LOCAL_OBJECT_IDS) != 144
            or len(local_ids) != 144 or len(set(local_ids)) != 144
            or set(local_ids) != _LOCAL_OBJECT_IDS
            or sum(object_id in _FIRST_COHORT_LOCAL_OBJECT_IDS for object_id in local_ids) != 128):
        raise AssertionError("local ownership denominator differs from central catalog")
    failure = _union_failure(
        PARTITION_SPECS, _LOCAL_OWNERSHIP_SPECS, _ownership.SEMANTIC_OWNERSHIP_SPECS
    )
    if failure is not None:
        raise AssertionError("partition union differs from central catalog: " + failure)
    failure = _refutation_coverage_failure(
        list(PARTITION_OBJECT_IDS),
        [object_id for object_id, _kinds in REFUTED_KINDS_BY_OBJECT],
        list(PENDING_REFUTATION_AUDIT_OBJECT_IDS),
    )
    if failure is not None:
        raise AssertionError("partition refutation coverage differs: " + failure)
    if len(_REFUTATIONS) != 2_944:
        raise AssertionError("partition refutation denominator differs")
    if any(
        cell in _REFUTATIONS
        or _status(_SPECS[cell[0]], _REVIEWS[cell[0]], cell[1]) != "APPLIES"
        for cell in (
            *_UNCHECKED_EXTERNAL_CALLABLES,
            *_EXPOSED_EFFECT_ROUTES,
            *((object_id, kind) for object_id, kind, _reason in OPEN_STATIC_METADATA_BASIS),
        )
    ):
        raise AssertionError("non-refutable effect boundary was not obligation-retained")
    paths = [path for spec in PARTITION_SPECS for path in spec.owned_paths]
    if len(paths) != 1_570 or len(paths) != len(set(paths)):
        raise AssertionError(
            "partition review path denominator differs: "
            f"total={len(paths)} unique={len(set(paths))}"
        )
    for object_id, review in _REVIEWS.items():
        spec = _SPECS[object_id]
        if review.applicable != _applicable(spec):
            raise AssertionError(object_id + " applicable-kind denominator differs")
        statuses = {kind: _status(spec, review, kind) for kind in REVIEW_KINDS}
        if {
            kind for kind, status in statuses.items() if status == "APPLIES"
        } != set(review.applicable):
            raise AssertionError(object_id + " explicit applicability differs")
        if (
            review.primary_kind in REVIEW_KINDS
            and all(review.primary_kind != kind for kind in review.applicable)
        ):
            raise AssertionError(object_id + " primary kind is not applicable")
        if set(review.role_paths) != set(review.applicable) or any(
            paths != review.owned_paths for paths in review.role_paths.values()
        ):
            raise AssertionError(object_id + " role evidence denominator differs")
        reasons = {
            kind: _reason(spec, review, kind) for kind in REVIEW_KINDS
        }
        if any(not reason.strip() for reason in reasons.values()):
            raise AssertionError(object_id + " classification matrix is incomplete")
        expected = {
            row["id"]: set(row["declaration_fields"])
            for kind in review.applicable
            for row in _shared._contract_rows(kind)
        }
        declarations = _declarations(spec, review)
        if set(declarations) != set(expected):
            raise AssertionError(object_id + " declaration denominator differs")
        compact_basis = _declaration_basis(spec)
        for obligation_id, fields in declarations.items():
            if set(fields) != expected[obligation_id] or any(
                type(value) is not str
                or not value.strip()
                or object_id not in value
                or _source_denominator(spec) not in value
                or compact_basis not in value
                or _declaration_basis_digest(spec) not in value
                or len(value) > 8192
                for value in fields.values()
            ):
                raise AssertionError(object_id + " declaration fields differ")


_catalog_check()


def _document(object_id: str, review: _shared._Review) -> dict[str, Any]:
    spec = _SPECS[object_id]
    classification: dict[str, dict[str, Any]] = {}
    for kind in REVIEW_KINDS:
        status, reason, paths = _cell(spec, review, kind)
        classification[kind] = {
            "status": status,
            "reason": reason,
            "evidence_paths": list(paths),
        }
    return {
        "primary_kind": review.primary_kind,
        "owned_paths": list(review.owned_paths),
        "classification": classification,
        "declarations": deepcopy(_declarations(spec, review)),
        "claim_boundary": CLAIM_BOUNDARY,
    }


def review_document() -> dict[str, Any]:
    """Return a defensive digest-free view of all 320 exact reviews."""
    return {
        object_id: _document(object_id, review)
        for object_id, review in _REVIEWS.items()
    }


def review_counts() -> dict[str, int]:
    """Return exact review-denominator counts for integration and diagnostics."""
    statuses = [
        _status(_SPECS[object_id], review, kind)
        for object_id, review in _REVIEWS.items()
        for kind in REVIEW_KINDS
    ]
    declarations = [
        fields
        for object_id, review in _REVIEWS.items()
        for fields in _declarations(_SPECS[object_id], review).values()
    ]
    return {
        "objects": len(_REVIEWS),
        "paths": sum(len(review.owned_paths) for review in _REVIEWS.values()),
        "decisions": len(statuses),
        "applies": statuses.count("APPLIES"),
        "refuted": statuses.count("DOES_NOT_APPLY"),
        "unresolved": statuses.count("UNRESOLVED"),
        "declarations": len(declarations),
        "declaration_fields": sum(len(fields) for fields in declarations),
    }


def unresolved_inventory() -> dict[str, tuple[str, ...]]:
    """Return the exact per-object kinds that remain UNRESOLVED."""
    return {
        object_id: tuple(
            kind
            for kind in REVIEW_KINDS
            if _status(_SPECS[object_id], review, kind) == "UNRESOLVED"
        )
        for object_id, review in _REVIEWS.items()
    }


# Kept as a local seam so changed-source behavior can be tested without editing
# the shared review contract or any repository source file.
_source_evidence = _shared._source_evidence


def _row_operands(row: Mapping[str, Any], *, object_id: str) -> tuple[
    tuple[str, tuple[str, ...]], ...
]:
    """Normalize one candidate's fixed operands without accepting ambiguity."""
    operands = row.get("operands")
    if type(operands) is not dict:
        raise ValueError("PACKAGE_SEMANTIC_REVIEW_OPERANDS_INVALID:" + object_id)
    normalized = []
    for name, targets in operands.items():
        if (
            type(name) is not str
            or not name
            or type(targets) not in {list, tuple}
            or any(type(target) is not str or not target for target in targets)
            or len(targets) != len(set(targets))
        ):
            raise ValueError("PACKAGE_SEMANTIC_REVIEW_OPERANDS_INVALID:" + object_id)
        normalized.append((name, tuple(sorted(targets))))
    return tuple(sorted(normalized))


_UNAPPLIED_DECLARATION_CODES = {
    "DOES_NOT_APPLY": "PACKAGE_SEMANTIC_REVIEW_REFUTED_DECLARATION_CONFLICT:",
    "UNRESOLVED": "PACKAGE_SEMANTIC_REVIEW_UNRESOLVED_DECLARATION_CONFLICT:",
}


def _preserve_decision(
    decision: Any,
    status: str,
    reason: str,
    evidence: list[dict[str, str]],
    *,
    object_id: str,
    kind: str,
) -> bool:
    """Preserve only an exact complete decision; same-status prose is not authority."""
    code = "PACKAGE_SEMANTIC_REVIEW_DECISION_CONFLICT:" + object_id + ":" + kind
    if decision is None:
        return False
    if (
        type(decision) is not dict
        or set(decision) != {"status", "reason", "evidence"}
        or type(decision["reason"]) is not str
        or type(decision["evidence"]) is not list
    ):
        raise ValueError(code)
    if decision["status"] == "UNRESOLVED":
        # UNRESOLVED carries no authority, so the canonical cell replaces it.
        return False
    if decision["status"] == "DOES_NOT_APPLY" and status == "UNRESOLVED":
        raise ValueError(
            "PACKAGE_SEMANTIC_REVIEW_REFUTATION_UNSUPPORTED:" + object_id + ":" + kind
        )
    if (
        decision["status"] != status
        or decision["reason"] != reason
        or decision["evidence"] != evidence
    ):
        raise ValueError(code)
    return True


def _blank_binding(binding: Any, fields: tuple[str, ...], *, code: str) -> bool:
    """Return True only for an empty placeholder; malformed bindings fail closed."""
    if binding is None:
        return True
    if (
        type(binding) is not dict
        or set(binding) != {"reason", "evidence", "declaration"}
        or type(binding["reason"]) is not str
        or type(binding["evidence"]) is not list
        or type(binding["declaration"]) is not dict
    ):
        raise ValueError(code)
    declaration = binding["declaration"]
    return (
        binding["reason"] == ""
        and binding["evidence"] == []
        and set(declaration) == set(fields)
        and all(value == "" for value in declaration.values())
    )


def _preserve_declaration(
    binding: Any,
    fields: tuple[str, ...],
    evidence: list[dict[str, str]],
    *,
    object_id: str,
    obligation_id: str,
) -> bool:
    """Preserve a complete declaration only with the exact full owned evidence."""
    code = (
        "PACKAGE_SEMANTIC_REVIEW_DECLARATION_CONFLICT:"
        + object_id
        + ":"
        + obligation_id
    )
    if _blank_binding(binding, fields, code=code):
        return False
    if (
        (binding["reason"] == "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."
         or (binding["reason"].startswith("reasons.vstd:")
             and binding["reason"].endswith("; fulfillment NOT_ESTABLISHED.")))
        and all(value == "NOT_ESTABLISHED" for value in binding["declaration"].values())
    ):
        # Demand-only compiler bindings are placeholders, not declarations;
        # re-derive the reviewed declaration instead of preserving them.
        return False
    declaration = binding["declaration"]
    if (
        not binding["reason"].strip()
        or set(declaration) != set(fields)
        or any(
            type(value) is not str or not value.strip()
            for value in declaration.values()
        )
        or binding["evidence"] != evidence
    ):
        raise ValueError(code)
    return True


def apply_package_semantic_review_partitions(
    root: str | Path,
    rows: Mapping[str, dict[str, Any]],
    files: Mapping[str, str],
) -> dict[str, dict[str, Any]]:
    """Apply all 320 reviews atomically to a deep copy of candidate rows.

    Only explicit labels and literal refutations are written as APPLIES or
    DOES_NOT_APPLY.  Every other cell is canonical UNRESOLVED with no evidence.
    """
    selected_root = Path(root).resolve(strict=True)
    if not selected_root.is_dir():
        raise ValueError("PACKAGE_SEMANTIC_REVIEW_ROOT_INVALID")
    if type(rows) is not dict:
        raise ValueError("PACKAGE_SEMANTIC_REVIEW_ROWS_INVALID")
    if type(files) is not dict or any(
        type(path) is not str
        or type(digest) is not str
        or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None
        for path, digest in files.items()
    ):
        raise ValueError("PACKAGE_SEMANTIC_REVIEW_FILES_INVALID")

    live_obligations = {
        kind: {
            row["id"]: tuple(row["declaration_fields"])
            for row in _shared._contract_rows(kind)
        }
        for kind in REVIEW_KINDS
    }
    known_obligations = {
        name for obligations in live_obligations.values() for name in obligations
    }
    plans: dict[str, dict[str, Any]] = {}
    for object_id, review in _REVIEWS.items():
        spec = _SPECS[object_id]
        row = rows.get(object_id)
        if type(row) is not dict:
            raise ValueError("PACKAGE_SEMANTIC_REVIEW_OBJECT_MISSING:" + object_id)
        if row.get("object_id") != object_id or row.get("kind") != review.primary_kind:
            raise ValueError(
                "PACKAGE_SEMANTIC_REVIEW_PRIMARY_KIND_DIFFERS:" + object_id
            )
        if _row_operands(row, object_id=object_id) != spec.operands:
            raise ValueError("PACKAGE_SEMANTIC_REVIEW_OPERANDS_DIFFER:" + object_id)
        owned = _shared._owned_file_paths(row)
        if owned != set(review.owned_paths):
            raise ValueError("PACKAGE_SEMANTIC_REVIEW_OWNERSHIP_DIFFERS:" + object_id)
        current = _shared._current_evidence(
            selected_root,
            review.owned_paths,
            files,
            object_id=object_id,
        )
        evidence_by_path = {item["path"]: item for item in current}

        classification = row.get("classification")
        obligations = row.get("obligations")
        specializations = row.get("specializations")
        if type(classification) is not dict or type(obligations) is not dict:
            raise ValueError("PACKAGE_SEMANTIC_REVIEW_BINDINGS_INVALID:" + object_id)
        if (
            type(specializations) is not list
            or any(type(kind) is not str for kind in specializations)
            or len(specializations) != len(set(specializations))
        ):
            raise ValueError(
                "PACKAGE_SEMANTIC_REVIEW_SPECIALIZATIONS_INVALID:" + object_id
            )
        for kind in REVIEW_KINDS:
            if _status(spec, review, kind) != "APPLIES" and (
                row["kind"] == kind or kind in specializations
            ):
                raise ValueError(
                    "PACKAGE_SEMANTIC_REVIEW_LABEL_CONFLICT:"
                    + object_id
                    + ":"
                    + kind
                )
        for name in obligations:
            if (
                type(name) is not str
                or name.split("-", 1)[0] in REVIEW_KINDS
                and name not in known_obligations
            ):
                raise ValueError(
                    "PACKAGE_SEMANTIC_REVIEW_OBLIGATION_UNKNOWN:"
                    + object_id
                    + ":"
                    + str(name)
                )

        preserve_decisions: set[str] = set()
        preserve_obligations: set[str] = set()
        remove_obligations: set[str] = set()
        for kind in REVIEW_KINDS:
            status, reason, paths = _cell(spec, review, kind)
            if _preserve_decision(
                classification.get(kind),
                status,
                reason,
                [evidence_by_path[path] for path in paths],
                object_id=object_id,
                kind=kind,
            ):
                preserve_decisions.add(kind)
            for obligation_id, fields in live_obligations[kind].items():
                binding = obligations.get(obligation_id)
                if status == "APPLIES":
                    if _preserve_declaration(
                        binding,
                        fields,
                        current,
                        object_id=object_id,
                        obligation_id=obligation_id,
                    ):
                        preserve_obligations.add(obligation_id)
                elif binding is not None:
                    code = (
                        _UNAPPLIED_DECLARATION_CODES[status]
                        + object_id
                        + ":"
                        + obligation_id
                    )
                    if not _blank_binding(binding, fields, code=code):
                        raise ValueError(code)
                    remove_obligations.add(obligation_id)

        plans[object_id] = {
            "opening_evidence": current,
            "evidence_by_path": evidence_by_path,
            "preserve_decisions": preserve_decisions,
            "preserve_obligations": preserve_obligations,
            "remove_obligations": remove_obligations,
        }

    # Re-read only after all semantic conflicts have passed. No copied row is
    # changed when a source disappears or changes during the full preflight.
    for object_id, review in _REVIEWS.items():
        closing = _source_evidence(selected_root, review.owned_paths)
        if closing != plans[object_id]["opening_evidence"]:
            raise ValueError("PACKAGE_SEMANTIC_REVIEW_SOURCE_CHANGED:" + object_id)

    result = deepcopy(rows)
    for object_id, review in _REVIEWS.items():
        row = result[object_id]
        spec = _SPECS[object_id]
        plan = plans[object_id]
        for kind in REVIEW_KINDS:
            if kind in plan["preserve_decisions"]:
                continue
            status, reason, paths = _cell(spec, review, kind)
            row["classification"][kind] = {
                "status": status,
                "reason": reason,
                "evidence": [
                    deepcopy(plan["evidence_by_path"][path]) for path in paths
                ],
            }
        for name in plan["remove_obligations"]:
            row["obligations"].pop(name, None)
        for name, declaration in _declarations(spec, review).items():
            if name in plan["preserve_obligations"]:
                continue
            kind = name.split("-", 1)[0]
            row["obligations"][name] = {
                "reason": (
                    _reason(spec, review, kind)
                    + " This Tier-0 declaration names the reviewed exact-source "
                    "boundary only; mechanism execution, semantic truth, and "
                    "Tier-1-plus fulfillment remain unestablished."
                ),
                "evidence": [
                    deepcopy(plan["evidence_by_path"][path])
                    for path in review.owned_paths
                ],
                "declaration": dict(declaration),
            }
        for kind in review.applicable:
            if kind != row["kind"] and kind not in row["specializations"]:
                row["specializations"].append(kind)
    return result


__all__ = [
    "CLAIM_BOUNDARY",
    "EXPOSED_EFFECT_ROUTE_BASIS",
    "OBLIGATION_RETENTION_APPLIES",
    "OBLIGATION_RETENTION_APPLICABILITY_BASIS",
    "PARTITION_OBJECT_IDS",
    "PARTITION_SPECS",
    "REFUTATION_BASIS",
    "REFUTED_KINDS_BY_OBJECT",
    "REVIEW_KINDS",
    "SOURCE_AUDITED_APPLICABILITY_BASIS",
    "UNCHECKED_EXTERNAL_CALLABLE_BASIS",
    "apply_package_semantic_review_partitions",
    "obligation_retention_reason",
    "review_counts",
    "review_document",
    "unresolved_inventory",
]
