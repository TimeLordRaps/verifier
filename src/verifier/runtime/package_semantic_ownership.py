"""Audited minimum semantic ownership splits for Verifier's package graph.

Terminology: application programming interface (API).

Terminology: Advanced Micro Devices (AMD); abstract syntax tree (AST); central
processing unit (CPU); directed acyclic graph (DAG); hash-based message
authentication code (HMAC); identifier (ID); JavaScript Object Notation (JSON);
JSON Lines (JSONL); NVIDIA Management Library (NVML); Software Bill of Materials
(SBOM); Supply Chain
Integrity, Transparency, and Trust (SCITT); system management interface (SMI);
Verifier Standard (VSTD); YAML Ain't Markup Language (YAML).

The package manifest migration historically assigned broad directory catch-alls.
Those rows hide materially different protocols, ledgers, controls, sensors and
policies behind one generic OBJECT.  This catalog names the smallest current
path partitions established by the package audit.  It is deliberately data-only:
using a row still requires repository-specific declarations and mechanisms.

Claim boundary: this is not a complete partition of ``src/verifier`` and it does
not establish namespace admission or polish conformance.  Ownership is currently
path-granular.  Co-resident mechanisms such as Claim Garden registration, upload,
finalization and claim publication therefore remain one compound instance until
surface-granular ownership exists.  Roles accumulate; no row asserts physical
confinement, ROBOT/FINBOT status, real-money effects, or publication authority.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any, Iterable, Mapping

from verifier.runtime.package_semantic_ownership_model import (
    RootRoleDecision,
    SemanticOwnershipSpec,
    ownership_spec as _spec,
)
from verifier.runtime.package_semantic_ownership_domains import (
    DOMAIN_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_experiments import (
    EXPERIMENT_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_hardware_interop import (
    HARDWARE_INTEROP_OWNERSHIP_SPECS,
)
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
from verifier.runtime.package_semantic_ownership_tests_fixtures import (
    TEST_FIXTURE_OWNERSHIP_SPECS,
)
from verifier.runtime.package_semantic_ownership_normative_assets import (
    NORMATIVE_ASSET_OWNERSHIP_SPECS,
)
from verifier.runtime import package_api_surface_admission as _api_surface_admission
from verifier.runtime import package_semantic_ownership_current_untracked as _current_untracked
from verifier.runtime import package_semantic_ownership_domains_agency_collective as _agency_collective
from verifier.runtime import package_semantic_ownership_domains_context as _domain_context
from verifier.runtime import package_semantic_ownership_domains_sim_model as _sim_model
from verifier.runtime import package_semantic_ownership_domains_systems as _domain_systems
from verifier.runtime import package_protocol_dependency_relation as protocol_relation
from verifier.runtime import tier_zero_manifest as _tier_zero_manifest


SCHEMA_VERSION = "verifier-package-semantic-ownership-2"
CLAIM_BOUNDARY = (
    "Audited minimum path-level ownership splits only; not a complete package "
    "partition, namespace admission result, polish result, physical-confinement "
    "claim, financial-effect claim, or publication authority. Co-resident "
    "surfaces remain one compound instance until surface ownership is supported."
)

# Exact IDs and kinds from the declarative graph that compiles to objects.vstd.
# Operand resolution is about graph identity, not whether the target's source
# ownership row has already passed this separate aggregate audit.
_INSTALLED_OBJECT_KINDS = {
    row["object_id"]: row["object_kind"]
    for row in _tier_zero_manifest.installed_object_declarations()
}


@dataclass(frozen=True, slots=True)
class AggregateBatchStatus:
    """One standalone audit's explicit central-admission partition.

    A blocked object remains visible here and absent from the admitted catalog.
    ``blocked`` never means DOES_NOT_APPLY; it means that the source owner or a
    required relation remains UNKNOWN at this aggregate coordinate.
    """

    name: str
    candidate_object_ids: tuple[str, ...]
    accepted_object_ids: tuple[str, ...]
    blocked_object_ids: tuple[str, ...]
    state: str
    reason: str

    @property
    def counts(self) -> tuple[int, int, int]:
        """Return candidate, accepted and blocked cardinalities."""
        return (
            len(self.candidate_object_ids),
            len(self.accepted_object_ids),
            len(self.blocked_object_ids),
        )


@dataclass(frozen=True, slots=True)
class AggregateFinding:
    """A deterministic fail-closed aggregate or API-overlay finding."""

    code: str
    object_id: str
    reason: str
    operand_role: str | None = None
    target_id: str | None = None
    required_kinds: tuple[str, ...] = ()


def _aggregate_finding_key(item: AggregateFinding) -> tuple:
    return (
        item.code,
        item.object_id,
        item.operand_role or "",
        item.target_id or "",
        item.required_kinds,
        item.reason,
    )


_AGGREGATE_FINDING_KEY = _aggregate_finding_key


# Repository-admission support is split from the broad runtime VERIFIER owner.
# Each row is the exact path denominator audited together; declaration truth and
# later-tier execution remain separate from assigning these source bytes.
_RUNTIME_ADMISSION_SPECS = (
    _spec(
        "vstd-runtime-package-marker",
        "VERIFIER",
        ("src/verifier/runtime/__init__.py",),
        "Inert runtime package and public-module marker.",
        "The package marker needs an exact owner so it cannot inherit behavioral consequence roles from a broad runtime catch-all.",
        "It declares a Python package only and performs no checking, acquisition, effect, policy decision, physical action or financial action.",
    ),
    _spec(
        "vstd-namespace-rule-engine",
        "POLICY",
        (
            "src/verifier/runtime/namespace_classification.py",
            "src/verifier/runtime/namespace_consequences.mjs",
            "src/verifier/runtime/namespace_consequences.py",
            "src/verifier/runtime/namespace_contracts.py",
            "src/verifier/runtime/namespace_dominance.py",
            "src/verifier/runtime/namespace_refutation.py",
        ),
        "Installed kind contracts, classification rules, consequence closure and mandatory-path dominance policy.",
        "Repository admission depends on explicit rule scope, precedence, revisions and fail-closed behavior rather than filename inference.",
        "These sources compute declared rules only; they do not prove subject behavior, discovery completeness, effect containment or higher-tier conformance.",
    ),
    _spec(
        "vstd-namespace-source-census",
        "SENSOR",
        (
            "src/verifier/runtime/namespace_discovery.py",
            "src/verifier/runtime/namespace_exports.py",
            "src/verifier/runtime/namespace_html.py",
            "src/verifier/runtime/namespace_metadata.py",
            "src/verifier/runtime/namespace_source_imports.py",
            "src/verifier/runtime/namespace_svg.py",
            "src/verifier/runtime/source_declaration_inputs.py",
        ),
        "Current repository-byte and exposed-surface census with isolated supported-language parser dispatch.",
        "Direct source acquisition, derived measurements and parser exchanges need explicit observation, policy, protocol and failure semantics.",
        "Coverage is limited to supported static grammars and selected paths; parser processes are not subject sandboxes and prove neither runtime reachability nor complete semantics.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
    ),
    _spec(
        "vstd-manifest-admission",
        "VERIFIER",
        (
            "src/verifier/runtime/namespace_manifest.py",
            "src/verifier/runtime/package_manifest.py",
            "src/verifier/runtime/tier_zero_manifest.py",
        ),
        "Strict manifest readers, typed composition validators and retained/additive package-graph bridge.",
        "Admission reads selected declaration bytes and applies finite structural policy, so source and decision boundaries must remain explicit.",
        "Structural declaration admission establishes neither implementation truth nor any numbered tier beyond the bounded repository-admission question.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-package-semantic-review-policy",
        "VERIFIER",
        (
            "src/verifier/runtime/package_namespace_review.py",
            "src/verifier/runtime/package_original_kind_catalog.py",
            "src/verifier/runtime/package_original_kind_catalog_domains.py",
            "src/verifier/runtime/package_original_kind_catalog_experiments_hardware.py",
            "src/verifier/runtime/package_original_kind_catalog_python_apps_public_cli.py",
            "src/verifier/runtime/package_original_kind_catalog_repository_assets.py",
            "src/verifier/runtime/package_original_kind_catalog_retained.py",
            "src/verifier/runtime/package_original_kind_catalog_runtime.py",
            "src/verifier/runtime/package_original_kind_catalog_scripts_examples.py",
            "src/verifier/runtime/package_original_kind_catalog_tests_normative.py",
            "src/verifier/runtime/package_original_kind_profiles.py",
            "src/verifier/runtime/package_original_kind_review.py",
            "src/verifier/runtime/package_original_review_computation.py",
            "src/verifier/runtime/package_original_review_people.py",
            "src/verifier/runtime/package_original_review_systems.py",
            "src/verifier/runtime/package_api_surface_admission.py",
            "src/verifier/runtime/package_semantic_review_admission.py",
            "src/verifier/runtime/package_semantic_review_commands.py",
            "src/verifier/runtime/package_semantic_review_core.py",
            "src/verifier/runtime/package_semantic_review_hardware_cli.py",
            "src/verifier/runtime/package_semantic_review_operations.py",
            "src/verifier/runtime/package_semantic_review_package_object.py",
            "src/verifier/runtime/package_semantic_review_partitions.py",
            "src/verifier/runtime/package_semantic_review_polish.py",
            "src/verifier/runtime/package_semantic_review_records.py",
            "src/verifier/runtime/package_semantic_review_scripts.py",
            "src/verifier/runtime/package_semantic_review_self_polish.py",
            "src/verifier/runtime/package_semantic_review_subjects.py",
            "src/verifier/runtime/package_semantic_review_verifier.py",
        ),
        "Atomic current-source Tier-0 applicability and declaration review family.",
        "Hard-coded repository review policy acquires and recaptures every selected source denominator before filling classifications and declarations.",
        "These reviews complete declared reasons only; they do not execute mechanisms, establish Tier-1-plus truth, confer external authority, release or deploy.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-package-semantic-ownership-policy",
        "POLICY",
        (
            "src/verifier/runtime/package_semantic_ownership.py",
            "src/verifier/runtime/package_semantic_ownership_current_untracked.py",
            "src/verifier/runtime/package_semantic_ownership_domains.py",
            "src/verifier/runtime/package_semantic_ownership_domains_agency_collective.py",
            "src/verifier/runtime/package_semantic_ownership_domains_context.py",
            "src/verifier/runtime/package_semantic_ownership_domains_sim_model.py",
            "src/verifier/runtime/package_semantic_ownership_domains_systems.py",
            "src/verifier/runtime/package_semantic_ownership_experiments.py",
            "src/verifier/runtime/package_semantic_ownership_hardware_interop.py",
            "src/verifier/runtime/package_semantic_ownership_model.py",
            "src/verifier/runtime/package_semantic_ownership_normative_assets.py",
            "src/verifier/runtime/package_semantic_ownership_python_apps.py",
            "src/verifier/runtime/package_semantic_ownership_public_cli.py",
            "src/verifier/runtime/package_semantic_ownership_repository_assets.py",
            "src/verifier/runtime/package_semantic_ownership_scripts_examples.py",
            "src/verifier/runtime/package_semantic_ownership_tests_fixtures.py",
        ),
        "Explicit path-disjoint package source partition and object-kind assignment policy.",
        "Every specialized child needs one inspectable source owner and boundary instead of accidental broad catch-all ownership.",
        "Catalog validity is not repository admission, semantic review, mechanism execution, release or deployment.",
    ),
    _spec(
        "vstd-package-source-profile-pending-codec",
        "VERIFIER",
        ("src/verifier/runtime/package_source_profile_carry.py", "src/verifier/runtime/package_source_profile_pending.py"),
        'Predecessor-bound association verification, conservative carry, current demand and retained-owner review, and separate statics source-delta and current-primary reviews.',
        "These sources preserve UNKNOWN carry, reconstruct supported ledger demands and verify one explicitly selected registered owner-metadata cohort. The seven separately registered selections are EVENT/SPACE/TIME with nine reviewed source files, HYPER/OWNER/TRAIN with eleven, IDENTITY with six, the fixed agency-role-receipt cohort with nine owners, thirty-four files and 1,222 exact ordered surfaces, the separate execution-environment singleton with six files and 183 exact ordered surfaces, and the protected package-GRAPH singleton with four files and 162 exact ordered source surfaces, and the separate protected HARNESS singleton with eighteen files and 387 exact ordered source surfaces. Policy and review identities select exactly one cohort at publication and recovery; fresh selected source, complete ordered surfaces, retained per-path identities, logical and physical ownership and sole-ledger re-capture remain mandatory. IDENTITY retains POLICY/PROTOCOL and actor/role operands and requires the CONTROLLER question to remain UNRESOLVED. The cohorts are never combined into one metadata batch, and the registered HYPER declaration preserves its exact retained operand target order. The new selection preserves the seven existing source VERIFIER root-role decisions, their canonical source specifications and their distinct exact stored specialization order, plus the separately reviewed ROLE/RECEIPT data and all seventy-four stored classification cells. Source-established roles and conservative obligation-retention roles remain separate; stored RECEIPT LEDGER UNRESOLVED and MEASUREMENT DOES_NOT_APPLY are not reconciled with the context audit's MEASUREMENT UNKNOWN. Aggregate conservation removes only complete source-specification duplicates and preserves original readiness, batch-status and unresolved sidecars. The execution-environment selection requires its complete source-bound six-file ENV declaration, empty operands, existing VERIFIER root decision, all thirty-seven stored classification cells and exact stored MEASUREMENT/SENSOR/POLICY order. Its source context establishes POLICY and bounded digital-acquisition SENSOR applicability, while MEASUREMENT remains UNKNOWN there and its conservative stored demand is retained. Digital applicability checks the exact reviewed collector and evaluator source structure under the current parser; it establishes no actual acquisition, calibration, measurement, host identity or fulfilled obligation. The exact context source declaration is checked before registering the sole compound. The context batch remains non-owning and blocked with its original readiness and unresolved sidecars; the retained conservative compound and the context decisions remain distinct. All 675 historical source questions and all fulfillment states remain unchanged. Each operation permits only its explicitly named field changes and preserves every other answer; no eligible-association count is promised. The separate statics operation checks forty-four existing source bindings, eight positive classifications, twenty-one source descriptions and fifteen compiler-reproduced NOT_ESTABLISHED demands. It permits only the reviewed source references and semantic identity, one current primary rationale, the fifteen-association union and their derived profile/graph commitments; all other answers, statuses and dependencies are preserved. The distinct current-primary operation requires all forty-four associations already recorded, no selected pending association, and the exact current source, selected audit and ownership, sole-ledger demands, compiler reconstruction and provider bytes. A changed reason additionally requires a complete prior eighty-assignment profile body that reproduces the stored compiler reason; only pending-codec scope and VERIFIER reason prose may differ from the current body, while the other seventy-nine assignment values stay identical. It changes only one current VERIFIER reason and promotes no association; every reference, semantic identity, source-profile value, graph commitment and other answer stays exact. An already-current reason can receive only a fresh current review with prior-transaction continuity NOT_ESTABLISHED. Active recovery requires the exact retained proof. The legacy source-delta path keeps its partial-profile refusal. The GRAPH selection derives its typed members from the complete selected namespace, retaining declared order rather than substituting a catalog or legacy denominator. It validates the six-key protected adapter, directed commitments, source profile, current census and fixed providers, complete four-file scope and exclusive physical ownership. Its sole metadata effect is the exact reviewed ownership reason: payload, operands, every answer, source coordinate/profile and the one existing representation update remain unchanged. Existing compiler consumers require full selected context, copy the whole current GRAPH row and refuse unsupported member, surface, profile, answer or update changes. Registration alone grants no GRAPH handoff, ordinary compiler success, eligibility, fulfilled obligation, current-source proof or publication authority. A distinct HARNESS current-source association operation accepts a bounded portable prior-source witness and reconstructs the current whole-path review through the official selected full-profile applicator and namespace review builders from empty classification and obligation maps. It requires the complete eighteen-file, 387-surface compound, current logical and physical ownership, sole-ledger and fixed-provider proofs, and every same-path association. It permits only the selected reference digests, one semantic identity and the derived graph commitment, preserving recorded and pending placement, all other answer content and the exact forty-five-row protected launch payload. Unsupported, inactive, missing or conflicting citations refuse the whole path. The full witness and current-review proof are sealed, retained and freshly rederived at publication and recovery. It promotes no association and grants no HARNESS owner registration, launch-currentness, external-source freshness, fulfilled obligation or historical authority. When no non-GRAPH registered owner cohort matches the sealed identity, the optional protected GRAPH fallback still performs complete current capture. If that capture raises ValueError, the resolver refuses with OWNER_SCOPE_INPUT_BINDING_DIFFERS and preserves the exact original exception as its cause. Successful matching, all policy/specification/scope/provider/physical/sole-ledger/answer guards and fresh recovery rederivation remain unchanged. This translates refusal identity only; it neither accepts an invalid selected layout nor infers eligibility, source freshness, fulfilled obligations, historical authority or publication permission. The HARNESS selection preserves eighteen files, 387 surfaces, forty-five launches, thirty-seven classifications and 675 historical questions. Canonical prior bytes are DATA. Fresh root, compiler, ledger, provider and physical owner proof plus completed zero-promotion transport precede one reason change. Full proof is sealed, PREPARED and exactly rederived at recovery. Demand eligibility needs fresh proof; no fixed count. Component views and AGENT UNKNOWN remain. Both protected owners bind raw or normalized rows only to the SAME selected document via the unchanged decoder. No effect, permission, fulfillment, polish or historical authority follows.",
        'Each review is limited to its declared operation and exact source scope. Current statics reconstruction is not historical authorship, whole-catalog validation, full source-role completeness, fulfilled obligations, general source freshness, admission, polish, release or external authority. Caller captures remain untrusted until the guarded controller rederives the exact transform at publication or recovery. The complete prior profile is bounded data, not a second ledger or historical review authority; CURRENT alone grants no recovery or prior-transaction claim.',
    ),
    _spec(
        "vstd-package-source-profile-pending-view",
        "VERIFIER",
        ("src/verifier/runtime/package_source_profile_pending_view.py",),
        "Bounded pending-coordinate page and cursor consistency checking.",
        "The source rederives pending coordinates, validates cursor commitments and produces bounded serialized page bytes from caller-supplied predecessor and census values.",
        "The source census value and unkeyed cursor do not authenticate a selected root, prior page consumption, historical review, semantic truth, refresh permission or publication authority.",
    ),
    _spec(
        "vstd-package-source-profile-diagnostic",
        "VERIFIER",
        ("src/verifier/runtime/package_source_profile_diagnostic.py",),
        "Selected-root incomplete-profile diagnostics and explicit delegation of pending-only registry carry.",
        "The route observes the selected root and delegates an explicit --carry request to guarded registry publication while reporting unresolved review state.",
        "Default diagnostics are read-only. Explicit carry may replace local generated registry bytes; endpoint equality is not atomic, and neither mode establishes source freshness, historical review, fulfillment, admission, downstream publication, release or deployment.",
    ),
    _spec(
        "vstd-package-graph-contract",
        "VERIFIER",
        (
            "src/verifier/runtime/package_contract_coverage.py",
            "src/verifier/runtime/package_contract_profiles.py",
            "src/verifier/runtime/package_graph_representation.py",
        ),
        "Finite declared dependency-edge projection and exact package contract-denominator checks.",
        "Graph membership and registered route coverage are policy-selected structural questions distinct from generic VERIFIER behavior.",
        "Declared graph and route accounting do not establish dynamic causality, runtime effects or normative completeness.",
        "POLICY",
    ),
    _spec(
        protocol_relation.OBJECT_ID,
        protocol_relation.PRIMARY_KIND,
        protocol_relation.OWNED_PATHS,
        protocol_relation.REPRESENTATION_ROLE,
        protocol_relation.NECESSITY_REASON,
        protocol_relation.CONSEQUENCE_BOUNDARY,
        operands=protocol_relation.validate_operands(protocol_relation.OPERANDS),
    ),
    _spec(
        "vstd-package-instance-evidence",
        "VERIFIER",
        ("src/verifier/runtime/package_instance_evidence.py",),
        "Selected file snapshots and policy-bound native instance rechecker execution.",
        "Running a registered checker over acquired bytes has explicit authority, effect, observation and failure consequences.",
        "The selected instance proposition and trusted checker execution are not sandboxing, whole-package proof, physical control or financial authority.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-package-kind-requirements",
        "VERIFIER",
        ("src/verifier/runtime/package_kind_requirements.py",),
        "Source discovery, isolated-parser exchange, consequence closure and obligation-selection assessment.",
        "Selecting required kinds from current source crosses observation and parser boundaries and applies consequential policy.",
        "Derived requirements do not convert records, establish final domain applicability, prove confinement or discharge selected obligations.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
    ),
    _spec(
        "vstd-package-obligation-candidate",
        "VERIFIER",
        ("src/verifier/runtime/package_obligation_candidate.py",),
        "Candidate-card, manifest and reason-ledger acquisition under finite selection rules.",
        "Candidate selection consumes current repository evidence and policy and therefore needs explicit observation and decision boundaries.",
        "A validated candidate remains an inferred proposal; owner adoption, normative closure and mechanism truth remain unestablished.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-package-owner-decision",
        "PROTOCOL",
        ("src/verifier/runtime/package_owner_decision.py",),
        "Configured-key owner-decision acquisition and authentication against selected policy and time windows.",
        "A signed participant statement has message authority, replay, compatibility and policy semantics distinct from generic package data.",
        "The configured-key statement establishes neither human or legal authority, semantic truth nor release authority.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-native-operation-metadata",
        "VERIFIER",
        (
            "src/verifier/runtime/native_operation_cli.py",
            "src/verifier/runtime/native_operation_contracts.py",
        ),
        "Installed native-route source, signature, schema and selection metadata introspection.",
        "Native operation admission requires explicit metadata-source and selection-policy boundaries.",
        "Metadata availability establishes neither route execution, effects nor a complete obligation census.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-object-context-closure",
        "VERIFIER",
        ("src/verifier/runtime/object_context_closure.py",),
        "Source-bound composition of selected object, context and security rechecks.",
        "Closure consumes current source evidence, invokes selected in-process recheckers, and applies finite composition policy that must be reviewable explicitly.",
        "Selected composition establishes no authority, permissions, release, retained history or complete security claim.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
)


_RUNTIME_COMMAND_SPECS = (
    _spec(
        "vstd-artifact-snapshot-transaction",
        "TRANSACTION",
        ("src/verifier/runtime/artifact_snapshot.py",),
        "Bounded source acquisition and exclusive local artifact file or directory materialization.",
        "Snapshot publication changes caller-selected filesystem state and therefore needs explicit observation, effect, commit and retry semantics.",
        "The local snapshot establishes no provenance authority, lock, crash durability, atomic multi-file commit, physical effect or financial effect.",
        "ACTUATOR",
        "MEASUREMENT",
        "SENSOR",
    ),
    _spec(
        "vstd-accessibility-artifact-reader",
        "VERIFIER",
        ("src/verifier/runtime/accessibility_cli.py",),
        "Caller-selected accessibility projection through an unsealed command-argument and path-coercion boundary.",
        "The public handler reads attributes from a caller-supplied namespace and coerces its path without a runtime type seal, so every delegated consequence role remains explicit while artifact interpretation stays bounded.",
        "Applicability retains delegated obligations without asserting any effect occurred; an explanation is not artifact validity, evidence authentication, identity, authority, physical or financial effect, publication, release, or higher-tier proof.",
        "ACTUATOR",
        "ASSET",
        "CONTROLLER",
        "FINBOT",
        "LEDGER",
        "MARKET",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "ROBOT",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-graph-topology-reader",
        "VERIFIER",
        ("src/verifier/runtime/graph_topology_cli.py",),
        "Secure local graph-record acquisition and topology-contract projection.",
        "Topology checks depend on exact selected records and declared structural policy rather than generic VERIFIER ownership.",
        "The projection establishes neither an enclosing receipt's validity nor runtime causality or external authority.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-current-object-reader",
        "VERIFIER",
        ("src/verifier/runtime/current_object_cli.py",),
        "Selected request, policy and certificate acquisition for one installed bounded object replay.",
        "Replay selection, current input acquisition and installed in-process checker invocation require explicit observation, effect and fail-closed policy semantics.",
        "The route performs no network publication and establishes no broader object, application or release conformance.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-experimental-workflow-reader",
        "VERIFIER",
        ("src/verifier/runtime/experimental_workflow_cli.py",),
        "Selected snapshot acquisition under an explicitly non-normative experimental workflow profile.",
        "Snapshot interpretation depends on current bytes and declared policy that must not be confused with live provider state.",
        "It makes no live GitHub request and establishes no normative clearance, external authority, effect or release decision.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-security-artifact-reader",
        "VERIFIER",
        ("src/verifier/runtime/security_cli.py",),
        "Bounded local security-artifact acquisition and fixed dangerous-pathway replay selection.",
        "Selected in-process security-rechecker invocation needs exact input provenance plus explicit effect and decision scope.",
        "A fixed replay is not a general security, confinement, application-safety or release proof.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-certification-command",
        "VERIFIER",
        ("src/verifier/runtime/certification_cli.py",),
        "Selected input acquisition, built-in certification execution and exclusive local output creation.",
        "Checker invocation and output publication have authority, observation, effect and failure boundaries beyond passive verification metadata.",
        "The command invokes no external domain mechanism and establishes no application-wide certification, sandboxing or endpoint authority.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-clearance-publication-preparation",
        "TRANSACTION",
        ("src/verifier/runtime/clearance_publish.py",),
        "Selected clearance and policy checks followed by local publication-preparation record creation.",
        "Preparing a durable local effect requires explicit input, authority, commit, observation and policy treatment.",
        "The path performs no transport, credential read, external approval or production publication and grants no release authority.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-demo-specimen-materializer",
        "VERIFIER",
        ("src/verifier/runtime/demo.py",),
        "Adversarial scenario checks with optional collision-checked specimen materialization.",
        "Optional local writes and selected scenario policy have explicit observation, effect and transaction boundaries.",
        "Demonstration specimens are examples, not general correctness, clearance, deployment, physical-effect or financial-effect proof.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-core-obligation-union-policy",
        "VERIFIER",
        ("src/verifier/runtime/core_obligation_union.py",),
        "Finite core-contribution union validation and structural adaptation policy.",
        "Combining obligation contributions needs explicit denominator, duplicate and compatibility rules.",
        "A clean structural union is not semantic completeness, external authority, execution evidence or release admission.",
        "POLICY",
    ),
    _spec(
        "vstd-security9-accounting-policy",
        "VERIFIER",
        ("src/verifier/runtime/core_security9_accounting.py",),
        "Finite Security-9 accounting denominator and source-binding policy.",
        "Security accounting requires explicit selected membership and source rules rather than an implicit checklist.",
        "Selection accounting authenticates neither semantic completeness nor mechanism truth or release qualification.",
        "POLICY",
    ),
    _spec(
        "vstd-application-authority-protocol",
        "PROTOCOL",
        ("src/verifier/runtime/core_application_authority.py",),
        "Configured-key scope and completeness statement replay under explicit status, time and revocation policy.",
        "Authenticated application statements require participant, ordering, replay, compatibility and policy semantics.",
        "Cryptographic replay is not human or legal authority, application acceptance, polish conformance or release permission.",
        "POLICY",
    ),
    _spec(
        "vstd-release-source-binding",
        "VERIFIER",
        ("src/verifier/runtime/release_source_binding.py",),
        "Exact supplied-byte commitments for source, archive, distribution, SBOM and public-surface roles.",
        "Release inputs require explicit role selection and equality policy before they can be compared.",
        "Equality to selected commitments establishes neither inventory authority, native replay, signing, upload nor release permission.",
        "POLICY",
    ),
)


_RUNTIME_POLISH_SPECS = (
    _spec(
        "vstd-tier-progression-controller",
        "VERIFIER",
        (
            "src/verifier/runtime/core_tier_progression.py",
            "src/verifier/runtime/tier_progression.py",
        ),
        "Finite nine- and ten-tier native DAG assessment and cumulative progression control.",
        "Observed prerequisite outcomes command whether later selected tiers may advance, requiring explicit feedback, effect and policy semantics.",
        "This is a finite selected-rank overlay, not whole-tier or application completeness, release authority, physical control or financial authority.",
        "ACTUATOR",
        "CONTROLLER",
        "MEASUREMENT",
        "POLICY",
    ),
    _spec(
        "vstd-application-release-controller",
        "VERIFIER",
        (
            "src/verifier/runtime/application_release.py",
            "src/verifier/runtime/core_application_release.py",
        ),
        "Release-consumer acquisition and finite native instance and gate replay orchestration.",
        "Release-facing progression acts on observed verification results and therefore needs explicit controller, effect and policy boundaries.",
        "A bounded result never authorizes release or deployment and does not establish a complete application denominator.",
        "ACTUATOR",
        "CONTROLLER",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-package-polish-controller",
        "VERIFIER",
        (
            "src/verifier/runtime/package_polish.py",
            "src/verifier/runtime/package_polish_schema_validation.py",
            "src/verifier/runtime/package_source_contracts.py",
        ),
        "Root GRAPH selection, source observation, worker/native checking, cumulative gating and final recapture orchestration.",
        "Package polish commands selected mechanisms and gates later states from acquired results across a process protocol.",
        "Missing instance or applicability evidence remains UNKNOWN; this source alone establishes no polished status, release or deployment authority.",
        "ACTUATOR",
        "CONTROLLER",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-package-self-polish-controller",
        "VERIFIER",
        ("src/verifier/runtime/package_self_polish.py",),
        "Recursive package self-assessment over source census, native execution, authority paths and gate outcomes.",
        "Self-assessment coordinates multiple observed and effectful mechanisms through bounded request-response records whose ordering and progression policy must remain explicit.",
        "A source-bound assessment is not external adoption, complete application proof, release or deployment authority.",
        "ACTUATOR",
        "CONTROLLER",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
    ),
    _spec(
        "vstd-package-self-polish-rechecker",
        "VERIFIER",
        ("src/verifier/runtime/package_self_polish_recheck.py",),
        "Independent reconstruction and replay of retained package-report invariants and native results.",
        "Rechecking a report invokes selected mechanisms and observes their correspondence under a bounded replay protocol.",
        "Report-integrity reproduction is not package truth, application closure, release qualification or deployment authority.",
        "ACTUATOR",
        "CONTROLLER",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
    ),
    _spec(
        "vstd-polish-assessment-engine",
        "VERIFIER",
        ("src/verifier/runtime/polish.py",),
        "Bounded polish catalog, object-composition assessment, registered objective replay and exact retained-result recheck engine.",
        "Assessment invokes selected registered mechanisms and derives source-bound observations under explicit admission, resource and acceptance policy, so its effects and failure semantics cannot remain hidden in a generic runtime owner.",
        "The engine returns bounded non-promoting records only; polished remains false, and it establishes neither inventory completeness, external authority, release, deployment, physical control nor financial effect.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
    ),
    _spec(
        "vstd-polish-command-controller",
        "CONTROLLER",
        ("src/verifier/runtime/polish_cli.py",),
        "Polish command parser, selected-file acquisition, subcommand dispatch and bounded result-rendering controller.",
        "Command routing sequences selected assessment, recheck, authority, report and preparation mechanisms from acquired inputs, requiring explicit feedback, effect, observation, policy and transaction boundaries.",
        "Dispatch and rendering do not establish mechanism truth, atomic preparation, sandboxing, polish promotion, release, deployment, physical control or financial authority.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-polish-capacity-policy",
        "POLICY",
        ("src/verifier/runtime/polish_capacity.py",),
        "Bounded polish transport and work-budget admission policy.",
        "Resource ceilings and rejection behavior must be explicit before any selected mechanism runs.",
        "Capacity admission discharges no numbered obligation and establishes no polish or release status.",
    ),
    _spec(
        "vstd-polish-findings-projection",
        "VERIFIER",
        ("src/verifier/runtime/polish_findings.py",),
        "Deterministic diagnostic-report projection and retained-finding comparison over supplied bytes.",
        "Supplied reports and comparison rules are measurement and policy inputs rather than an active source-acquisition mechanism.",
        "The projection performs no check replay, evidence authentication, run chronology reconstruction, fix or downstream execution.",
        "MEASUREMENT",
        "POLICY",
    ),
    _spec(
        "vstd-polish-inventory-policy",
        "VERIFIER",
        ("src/verifier/runtime/polish_inventory.py",),
        "Exact finite inventory applicability and coverage policy.",
        "A selected polish plan needs explicit membership, applicability and coverage rules.",
        "Finite plan closure is not normative exhaustiveness, native mechanism truth, application polish or release authority.",
        "POLICY",
    ),
    _spec(
        "vstd-polish-inventory-authority",
        "PROTOCOL",
        ("src/verifier/runtime/polish_inventory_authority.py",),
        "Configured-key admission of one exact selected inventory under explicit participant and policy replay.",
        "Inventory authority statements require authenticated participant, ordering, replay and policy semantics.",
        "Key-holder authentication is not normative completeness, independent semantic truth, application polish or release authority.",
        "POLICY",
    ),
    _spec(
        "vstd-polish-public-authority",
        "PROTOCOL",
        ("src/verifier/runtime/polish_public_authority.py",),
        "Public-key decision and status protocol for one bounded issuance subject.",
        "A public authority exchange needs explicit participants, message authority, replay, status and decision policy.",
        "It establishes no legal or human authority, completeness, native truth, consent or atomic invocation consumption.",
        "POLICY",
    ),
    _spec(
        "vstd-prdel-coverage-policy",
        "VERIFIER",
        ("src/verifier/runtime/prdel_coverage.py",),
        "Explanation, evidence-coverage and preventative-obligation policy checks.",
        "PRDEL coverage needs explicit denominator and rule correspondence rather than prose presence alone.",
        "Carried test receipts are not authenticated execution, predicate truth, application closure or promotion clearance.",
        "POLICY",
    ),
    _spec(
        "vstd-prdel-impact-graph",
        "VERIFIER",
        ("src/verifier/runtime/prdel_graph.py",),
        "Deterministic bounded AST relationship and impact projection over supplied snapshots.",
        "Static relationship traversal depends on explicit selection, bounds and impact policy.",
        "Static relations do not establish dynamic dispatch, runtime effects, complete applicability or promotion clearance.",
        "POLICY",
    ),
    _spec(
        "vstd-prdel-source-compiler",
        "VERIFIER",
        ("src/verifier/runtime/prdel_rules.py",),
        "Committed Git source acquisition and authored explanation-association compilation.",
        "Source compilation crosses a bounded Git process protocol and applies fail-closed authoring policy.",
        "Compilation does not invent motivation, prove predicates, authenticate execution or authorize publication or promotion.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
    ),
    _spec(
        "vstd-prdel-shard-protocol",
        "PROTOCOL",
        (
            "src/verifier/runtime/prdel_shard_index.py",
            "src/verifier/runtime/prdel_shards.py",
        ),
        "PRDEL partition, reconstruction and index protocol with optional independent source recompilation.",
        "Complete sharding needs ordering, linkage, compatibility and replay rules; source replay additionally acquires and executes a bounded compiler path.",
        "Transport and linkage integrity establish neither explanation truth, authenticated execution nor promotion clearance.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-prdel-v2-shard-protocol",
        "PROTOCOL",
        ("src/verifier/runtime/prdel_v2_shards.py",),
        "Bounded complete-document PRDEL partition and reconstruction protocol.",
        "Document shards require explicit participant, ordering, completeness, replay and compatibility rules.",
        "Transport integrity carries no independent verdict, source replay, execution evidence or promotion authority.",
        "POLICY",
    ),
    _spec(
        "vstd-public-checkability-protocol",
        "PROTOCOL",
        ("src/verifier/runtime/public_checkability.py",),
        "Disclosure request, consent and grant replay, node modes and finite public-evidence policy.",
        "Public checkability is a participant and authorization protocol whose ordering and scope must be explicit.",
        "It performs no publication and establishes neither public availability, confidential-proof support, claim correctness nor overall safety.",
        "POLICY",
    ),
)


_RUNTIME_SELF_POLISH_SPECS = (
    _spec(
        "vstd-self-polish-dynamics-controller",
        "VERIFIER",
        ("src/verifier/runtime/self_polish_dynamics.py",),
        "Fresh cumulative Tier-1 and Tier-2 triad replay, including process-backed fresh SIM variants.",
        "Progression acquires current source and replay outcomes, commands selected rechecks, and gates later states through bounded manifest and receipt exchanges.",
        "The fixed installed route union is not arbitrary-application completeness, a historical resource claim, physical control or financial authority.",
        "ACTUATOR",
        "CONTROLLER",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-self-polish-estate-authority",
        "PROTOCOL",
        ("src/verifier/runtime/self_polish_estate_authority.py",),
        "Configured-key replay of one exact self-polish estate-selection authority statement.",
        "Estate selection authority requires participant, message, replay, compatibility and policy semantics.",
        "Estate-scope key authority is not semantic applicability, evidence closure, polish conformance or release authority.",
        "POLICY",
    ),
    _spec(
        "vstd-self-polish-estate-evidence",
        "VERIFIER",
        ("src/verifier/runtime/self_polish_estate_evidence.py",),
        "Current source re-observation combined with optional signed estate and candidate authority protocols.",
        "Estate closure depends on exact current observations and authenticated bounded participant statements.",
        "It closes only the enumerated estate at one coordinate and proves neither broader repository completeness nor Tier-1 status.",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
    ),
    _spec(
        "vstd-self-polish-estate-native-sensor",
        "SENSOR",
        ("src/verifier/runtime/self_polish_estate_native_evidence.py",),
        "Exact selected-root candidate re-observation under installed category rules.",
        "Direct source correspondence is an observation mechanism with explicit sampling, missingness and policy scope.",
        "Source correspondence is not external authority, package completeness or semantic correctness beyond the registered check.",
        "MEASUREMENT",
        "POLICY",
    ),
    _spec(
        "vstd-self-polish-facet-reason-ledger",
        "LEDGER",
        ("src/verifier/runtime/self_polish_facet_reasons.py",),
        "Authoritative installed reason mapping with source-bound route and facet denominators.",
        "Reason identity and retained denominator changes require explicit history, observation and selection policy.",
        "Reason coverage establishes neither route outcomes, normative completeness, polish conformance nor release readiness.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-self-polish-native-adapters",
        "VERIFIER",
        ("src/verifier/runtime/self_polish_native_adapters.py",),
        "Named adapter policy that transforms cases and invokes selected builder callables.",
        "Trusted builder invocation is an in-process command-to-effect boundary selected by explicit adapter policy; the adapter does not establish a coordinated commit or retry transaction.",
        "The invocation is not a sandbox, and produced specimen bytes prove no wider property or tier conformance.",
        "ACTUATOR",
        "POLICY",
    ),
    _spec(
        "vstd-self-polish-native-case-registry",
        "DATA",
        (
            "src/verifier/runtime/self_polish_native_cases.py",
            "src/verifier/runtime/self_polish_native_sim_case_patch.py",
            "src/verifier/runtime/self_polish_native_tier3_cases.py",
            "src/verifier/runtime/self_polish_native_tier4_cases.py",
            "src/verifier/runtime/self_polish_native_tier5_cases.py",
            "src/verifier/runtime/self_polish_native_tier6_cases.py",
            "src/verifier/runtime/self_polish_native_tier7_cases.py",
            "src/verifier/runtime/self_polish_native_tier8_cases.py",
            "src/verifier/runtime/self_polish_native_tier9_cases.py",
        ),
        "Installed source-owned native case inputs, adapter selections and expected triad outcomes.",
        "Case admission and expected-result selection are policy data that must remain distinct from replay execution.",
        "Decoding and registration perform no replay and establish no route, tier, package, release or deployment conformance.",
        "POLICY",
    ),
    _spec(
        "vstd-self-polish-native-extension-registry",
        "DATA",
        ("src/verifier/runtime/self_polish_native_extensions.py",),
        "Exact generated-module observation and prepared extension membership and input policy.",
        "Prepared extensions depend on current generated bytes and explicit admission rules.",
        "Prepared inputs remain uninstalled and unqualified and establish no installed route or tier result.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
    _spec(
        "vstd-self-polish-native-replay-controller",
        "VERIFIER",
        (
            "src/verifier/runtime/self_polish_native_extension_replay.py",
            "src/verifier/runtime/self_polish_native_full_candidate.py",
            "src/verifier/runtime/self_polish_native_replay.py",
        ),
        "Source-bound mechanism resolution, builder and rechecker execution, triad observation and installed or prepared progression aggregation.",
        "Native replay invokes selected effectful mechanisms and aggregates their fixed request-response outcomes without establishing feedback-directed command control.",
        "Specimen discrimination is not whole-tier, package, release or deployment qualification and provides no physical or financial authority.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-self-polish-statics-controller",
        "VERIFIER",
        ("src/verifier/runtime/self_polish_statics.py",),
        "Installed and repository byte comparison, fresh prerequisite execution, Tier-3 specimen triads and final source recapture.",
        "Static-layer progression commands mechanisms and gates results on current observations across bounded process exchanges.",
        "Source equality is not host attestation, physical truth, full package polish, release authority or deployment evidence.",
        "ACTUATOR",
        "CONTROLLER",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-self-polish-tier-controller",
        "VERIFIER",
        ("src/verifier/runtime/self_polish_tiers.py",),
        "Numeric-tier orchestration over estate evidence, native replay, authority conditions, dependency progression and source recapture.",
        "Tier outcomes depend on observed prerequisites and policy-directed mechanism execution and therefore require explicit control semantics.",
        "A bounded numeric-tier result is not automatic full-application, release or deployment authority.",
        "ACTUATOR",
        "CONTROLLER",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
    ),
    _spec(
        "vstd-tier-zero-orchestrator",
        "VERIFIER",
        ("src/verifier/runtime/tier_zero.py",),
        "Repository and manifest estate acquisition plus independent Node reconciliation process orchestration.",
        "Repository admission observes current source and commands a bounded reconciliation exchange under fail-closed policy.",
        "Tier Zero establishes repository admission only; subprocess reconciliation is not sandboxing or Tier-1-plus conformance.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "SENSOR",
    ),
    _spec(
        "vstd-tier-zero-profile-policy",
        "POLICY",
        ("src/verifier/runtime/tier_zero_profile.py",),
        "Immutable installed Tier-Zero denominator, obligation reasons and finalization rule.",
        "Repository admission needs one explicit versioned profile and fail-closed completion policy.",
        "The profile declaration alone establishes no repository result, mechanism truth or higher-tier conformance.",
    ),
    _spec(
        "vstd-tier-zero-reason-ledger",
        "LEDGER",
        ("src/verifier/runtime/tier_zero_reasons.py",),
        "Source-bound authoritative route and slot reason identities with realization annotations.",
        "Retained reason identities and denominator correspondence require explicit history, observation and policy rules.",
        "Annotation binding proves neither the annotation's semantic claim nor repository or higher-tier fulfillment.",
        "MEASUREMENT",
        "POLICY",
        "SENSOR",
    ),
)


# The public VSTD 3 command facade is split by mechanism so registry projection,
# live discovery, virtual probing, and stored-receipt assessment do not inherit
# one another's consequences merely because they share a command family.  The
# dispatch facade itself does accumulate consequences of handlers it actually
# invokes: live acquisition, emitted observations, and bounded local commits.
_RUNTIME_HARDWARE_CLI_SPECS = (
    _spec(
        "vstd-hardware-cli-protocol",
        "PROTOCOL",
        (
            "src/verifier/runtime/hardware_cli.py",
            "src/verifier/runtime/hardware_cli_support.py",
        ),
        "Stable VSTD 3 parser, key-decoding, dispatch, output-framing and exit-status protocol.",
        "Command selection and framing cross a caller/tool boundary; dispatch reaches live acquisition, emitted observation, and local-write handlers, so sensor, measurement, transaction, policy, protocol and bounded software-effect semantics are necessary.",
        "The facade reaches host queries and bounded local writes but establishes no caller identity, authorization, sandbox, hardware fact beyond the reported observation, physical actuation, financial effect, publication or release authority.",
        "ACTUATOR",
        "ASSET",
        "CONTROLLER",
        "FINBOT",
        "LEDGER",
        "MARKET",
        "MEASUREMENT",
        "POLICY",
        "ROBOT",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-accelerator-profile-reader",
        "VERIFIER",
        ("src/verifier/runtime/hardware_registry_cli.py",),
        "Caller-selected accelerator-profile projection through a public registry dispatch boundary.",
        "The handler invokes list, get, and returned-object methods on a caller-supplied registry without a runtime type seal, so all delegated consequence roles stay explicit while selection and output policy remain bounded.",
        "Applicability retains delegated obligations without asserting any such effect occurred; PASS output establishes no device fact, caller identity, external authority, physical actuation, financial effect, publication or release.",
        "ACTUATOR",
        "ASSET",
        "CONTROLLER",
        "FINBOT",
        "LEDGER",
        "MARKET",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "ROBOT",
        "SENSOR",
        "TRANSACTION",
    ),
    _spec(
        "vstd-accelerator-discovery-command",
        "SENSOR",
        ("src/verifier/runtime/hardware_discovery_cli.py",),
        "Selected vendor or fixture adapter acquisition with optional local normalized-result publication.",
        "Adapter selection actively acquires device-shaped observations and may overwrite a named local output, so acquisition, policy, effect and failure boundaries are necessary.",
        "Vendor or fixture output establishes no device identity, physical attestation, calibration completeness, ownership or custody; retaining ROBOT and FINBOT keeps delegated effect obligations live but establishes neither physical actuation nor financial authority, and the optional write is neither atomic, exclusive nor durability-guaranteed.",
        "ACTUATOR",
        "ASSET",
        "CONTROLLER",
        "FINBOT",
        "LEDGER",
        "MARKET",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "ROBOT",
        "TRANSACTION",
    ),
    _spec(
        "vstd-virtual-firmware-probe-harness",
        "HARNESS",
        ("src/verifier/runtime/hardware_probe_cli.py",),
        "Deterministic in-process virtual accelerator lifecycle, receipt publication and validation harness.",
        "The probe runs a fixed open-loop emulator lifecycle, records a firmware-counter AccountingQuantity, and emits a local receipt, requiring explicit sequencing, effect, measurement, protocol, policy and transaction boundaries without implying a feedback CONTROLLER.",
        "This is a test-only virtual probe, not commodity or physical attestation, confinement, a ROBOT path, FINBOT authority, durable history or complete mediation beyond the reference emulator interface.",
        "ACTUATOR",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "TRANSACTION",
    ),
    _spec(
        "vstd-hardware-receipt-assessor",
        "VERIFIER",
        ("src/verifier/runtime/hardware_receipt_cli.py",),
        "Stored hardware-receipt validation, conformance, continuity, fleet, evidence and claim assessment commands.",
        "Acquiring a selected receipt and applying finite validation policy produces bounded observations that must remain separate from original execution truth and physical replay.",
        "Assessment proves no distinct actor, external authority, physical-world completeness, asset custody, publication, release, sandboxing or real-money effect.",
        "MEASUREMENT",
        "POLICY",
    ),
)


# The added-kind route family is one retained-evidence VERIFIER. Its twelve
# review-kind specializations keep every checker, retained-record, worker, and
# consequence obligation visible; they do not promote the represented
# MARKET/ROBOT/FINBOT subjects or their external effects.
_ADDED_KIND_BEHAVIORAL_SPECS = (
    _spec(
        "vstd-added-kind-behavioral-verifier",
        "VERIFIER",
        (
            "src/verifier/domains/contracts/finbot_checks.py",
            "src/verifier/domains/contracts/market_checks.py",
            "src/verifier/domains/contracts/robot_checks.py",
            "src/verifier/runtime/added_kind_behavioral_routes.py",
        ),
        "Source-bound MARKET, ROBOT and FINBOT retained-evidence certificate construction, independent replay, and isolated local POLICY-observation worker actuation.",
        "These four sources share exact conditional route policy, strict retained-byte decoding, consequence-graph replay, finite limits and certificate nonpromotion. All twelve review-kind roles remain explicit on the same inspectable VERIFIER owner so no worker, retained-record, certificate-lifecycle, market, robot, financial, or other consequence obligation is silently discarded.",
        "Operates on caller-supplied retained bytes and local values and may launch one exact isolated local software worker. The specializations establish obligations only, not represented external subjects: actual agency, harness binding, participant access, venue, financial authority, exposure, real-world endpoints, physical reach, reconciliation, safety and effects remain unestablished. This checker submits no live order or settlement, actuates no hardware, reaches no physical endpoint, moves no money, and establishes no runtime correspondence or legal authority.",
        "ACTUATOR",
        "ASSET",
        "CONTROLLER",
        "FINBOT",
        "LEDGER",
        "MARKET",
        "MEASUREMENT",
        "POLICY",
        "PROTOCOL",
        "ROBOT",
        "SENSOR",
        "TRANSACTION",
    ),
)


# The ASSET Tier-0 mechanism is one pure in-memory VERIFIER, distinct from the
# ASSET-1.1/2.1/3.1 routes that token_asset_execution checks against retained TOKEN
# subjects.  Its POLICY role comes only from check_observations, which accepts or
# refuses caller-supplied observations against a fresh evaluation.  It is not an
# ASSET subject, spawns no worker and carries no route.
_ASSET_TIER0_SPECS = (
    _spec(
        "vstd-asset-tier0-execution-verifier",
        "VERIFIER",
        ("src/verifier/runtime/asset_execution.py",),
        "Pure in-memory ASSET Tier-0 declaration specimen with typed quantities, an authority-gated idempotent supply journal, custody and encumbrance records, and exact reconciliation diagnostics.",
        "Its finite field statuses, route-correspondence rule and observation-acceptance decision are source-specific checks over caller-supplied retained records; generic package ownership cannot state that catalog presence or in-model reproduction is not a route PASS.",
        "Evaluates an in-memory specimen and caller-supplied retained observations, and reads its own local source bytes to bind its report. It is not an ASSET subject or instance and is not the ASSET-1.1, ASSET-2.1 or ASSET-3.1 route owner; it issues or redeems no real instrument, moves no backing or custody, spawns no worker, and establishes no issuer authority, signature validity, real custody, holding completeness, redemption terms, supply conservation, backing, carried_by_route or route PASS.",
        "POLICY",
    ),
)


# The two in-memory POLICY and TRANSACTION mechanisms below were audited as standalone rows in
# ``package_semantic_ownership_current_untracked`` (roles and boundaries are carried over from
# that audit).  They are admitted here as exact path owners only, with no retained-root decision:
# each remaining kind question stays UNRESOLVED until a source-cited decision is reviewed.
_ENFORCEMENT_COORDINATOR_SPECS = (
    _spec(
        "vstd-policy-enforcement-engine",
        "POLICY",
        (
            "src/verifier/runtime/policy_enforcement_execution.py",
            "src/verifier/runtime/policy_enforcement_routes.py",
            "src/verifier/runtime/policy_enforcement_worker.py",
        ),
        "Source-bound in-memory POLICY enforcement engine, its route cases and the isolated worker oracle that judges the engine's observations.",
        "enforce() decides each request under verified authority, exceptions, revisions, decision evidence and consequence roles and appends one hash-chained receipt per call, so the admission decision is POLICY. The route module starts the isolated worker and exchanges a nonce with source pins, and the worker runs the cases and judges them against an independent oracle, so the parent and worker exchange is PROTOCOL.",
        "Decides caller-supplied requests in process and observes only calls made through enforce. It does not execute downstream effects, prove key custody or signer identity, establish publication or currentness of revisions, or establish the truth of the facts behind decision evidence. FINANCIAL and PHYSICAL roles are enforced as gates only, so no ACTUATOR, ROBOT or FINBOT role is accumulated. The worker is an isolated interpreter, not a filesystem, network or host sandbox, its fixture keys are not trust roots, and a route PASS is local field evidence, never route conformance.",
        "PROTOCOL",
    ),
    _spec(
        "vstd-transaction-execution-coordinator",
        "TRANSACTION",
        ("src/verifier/runtime/transaction_execution.py",),
        "Deterministic in-memory two-resource transaction coordinator with a hash-chained journal.",
        "Prepare, commit, abort, compensate and reconcile are state transitions over a local hash-linked journal with retry and compensation rules, which is TRANSACTION. The same mutable in-memory journal and reconciliation provide a bounded LEDGER history; the append method does not make the public list immutable. The closed phase and replay state machine is PROTOCOL, and keyed authorization over canonical request bodies with precondition gating is POLICY.",
        "Mutates only in-memory LocalResource dictionaries. Precondition snapshot binding, keyed authorization, replay and bounded retry are established inside this model only. Durability, concurrent writers, external settlement, external atomicity, real authorizer identity and any finality beyond the local final record are NOT_ESTABLISHED, and the coordinator performs no external actuation.",
        "LEDGER",
        "POLICY",
        "PROTOCOL",
    ),
)


def _extend_exact_owner_paths(
    specs: tuple[SemanticOwnershipSpec, ...],
    object_id: str,
    additions: tuple[str, ...],
) -> tuple[SemanticOwnershipSpec, ...]:
    """Add audited paths to exactly one existing owner or refuse import."""
    matches = [item for item in specs if item.object_id == object_id]
    if len(matches) != 1:
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_SELF_HOST_OWNER_INVALID")
    return tuple(
        replace(
            item,
            owned_paths=tuple(sorted(set(item.owned_paths) | set(additions))),
        )
        if item.object_id == object_id
        else item
        for item in specs
    )


_AGGREGATE_TEST_PATHS = (
    "tests/test_package_api_surface_admission.py",
    "tests/test_package_semantic_ownership_aggregate.py",
    "tests/test_package_semantic_ownership_current_untracked.py",
    "tests/test_package_semantic_ownership_domains_agency_collective.py",
    "tests/test_package_semantic_ownership_domains_context.py",
    "tests/test_package_semantic_ownership_domains_sim_model.py",
    "tests/test_package_semantic_ownership_domains_systems.py",
)
# The systems audit has an explicit row-level partition: four TRAIN rows remain
# blocked on sixteen typed operands; the other forty-three rows satisfy the
# installed layout.  No other standalone batch currently exposes a ready row
# partition, so none is silently cherry-picked from those batches.
_SYSTEMS_BLOCKED_IDS = frozenset(
    blocker.object_id for blocker in _domain_systems.INTEGRATION_BLOCKERS
)
_SYSTEMS_ACCEPTED_SPECS = tuple(
    spec
    for spec in _domain_systems.DOMAIN_SYSTEMS_OWNERSHIP_SPECS
    if spec.object_id not in _SYSTEMS_BLOCKED_IDS
)
_AGENCY_ACCEPTED_SPECS = (
    _agency_collective.SEMANTIC_OWNERSHIP_SPECS
    if _agency_collective.aggregation_ready()
    and not _agency_collective.unresolved_records()
    else ()
)

_CURRENT_UNKNOWN = tuple(
    record
    for spec in _current_untracked.CURRENT_UNTRACKED_OWNERSHIP_SPECS
    for record in _current_untracked.applicability_records(spec)
    if record.status == "UNKNOWN"
)

# Keep the original typed records, not lossy booleans.  Consumers can inspect
# the exact source-owned reason; absence from RootRoleDecision never becomes a
# DOES_NOT_APPLY decision during aggregation.
AGGREGATE_UNRESOLVED_SIDECARS: tuple[tuple[str, tuple[Any, ...]], ...] = (
    ("context", _domain_context.unknown_decisions()),
    ("agency_collective", _agency_collective.unresolved_records()),
    ("systems", _domain_systems.UNRESOLVED_RECORDS),
    ("current_untracked", _CURRENT_UNKNOWN),
)
AGGREGATE_BLOCKER_SIDECARS: tuple[tuple[str, tuple[Any, ...]], ...] = (
    ("context", _domain_context.aggregation_blockers()),
    ("agency_collective", _agency_collective.integration_blockers()),
    ("sim_model", _sim_model.INTEGRATION_BLOCKERS),
    ("systems", _domain_systems.INTEGRATION_BLOCKERS),
    ("current_untracked", _current_untracked.INTEGRATION_BLOCKERS),
)


def _batch_status(
    name: str,
    specs: Iterable[SemanticOwnershipSpec],
    accepted_ids: Iterable[str],
    reason: str,
) -> AggregateBatchStatus:
    candidates = tuple(sorted(item.object_id for item in specs))
    accepted = tuple(sorted(set(accepted_ids)))
    if not set(accepted) <= set(candidates):
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_BATCH_PARTITION_INVALID")
    blocked = tuple(sorted(set(candidates) - set(accepted)))
    state = "ACCEPTED" if not blocked else ("PARTIAL" if accepted else "BLOCKED")
    return AggregateBatchStatus(name, candidates, accepted, blocked, state, reason)


AGGREGATE_BATCH_STATUSES: tuple[AggregateBatchStatus, ...] = (
    _batch_status(
        "context",
        _domain_context.DOMAIN_CONTEXT_OWNERSHIP_SPECS,
        (),
        "Two source roles, the GRAPH layout, and the OWNER ASSET obligations remain explicitly unresolved.",
    ),
    _batch_status(
        "agency_collective",
        _agency_collective.SEMANTIC_OWNERSHIP_SPECS,
        (item.object_id for item in _AGENCY_ACCEPTED_SPECS),
        "All eleven typed slots bind exact retained registry objects, and every added-kind obligation is either source-established or conservatively retained by the sole reasons.vstd.",
    ),
    _batch_status(
        "sim_model",
        _sim_model.SIM_MODEL_OWNERSHIP_SPECS,
        (),
        "Every SIM or MODEL row has unbound typed operands; target IDs are never invented.",
    ),
    _batch_status(
        "systems",
        _domain_systems.DOMAIN_SYSTEMS_OWNERSHIP_SPECS,
        (item.object_id for item in _SYSTEMS_ACCEPTED_SPECS),
        "Forty-three rows satisfy the installed layout; four TRAIN rows retain sixteen typed blockers.",
    ),
    _batch_status(
        "current_untracked",
        _current_untracked.CURRENT_UNTRACKED_OWNERSHIP_SPECS,
        (),
        "This batch remains held for exact current-source pin review; its 338 UNKNOWN applicability records are preserved.",
    ),
)


# The inventory is intentionally explicit.  Globs would make ownership change
# when unrelated files appear and would make duplicate-path review ambiguous.
# Explicit reviewed current scopes; this declaration alone does not perform the retained-root handoff.
_REVIEWED_AGENCY_HANDOFF_IDS = ('vstd-actor', 'vstd-agent', 'vstd-architecture', 'vstd-benchmark', 'vstd-bot', 'vstd-collective', 'vstd-human')
_REVIEWED_AGENCY_STORED_SPECIALIZATIONS = {'vstd-actor': ('POLICY',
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

def _reviewed_environment_spec() -> SemanticOwnershipSpec:
    """Bind one complete source view while retaining separate conservative demands."""
    expected = _spec('vstd-environment', 'ENV', ('src/verifier/domains/contracts/env_checks.py', 'src/verifier/domains/contracts/env_checks_projection.py', 'src/verifier/domains/contracts/env_configuration_surface.py', 'src/verifier/domains/contracts/env_executable.py', 'src/verifier/domains/contracts/env_pin_closure.py', 'src/verifier/domains/env.py'), 'declared-execution-environment-checks', 'Each ENV check replays retained process observations, configuration and installed mechanism bytes under explicit resource and allowlist policy, so the policy role must not hide inside a generic ENV owner.', 'The checks compare retained or supplied observations; collect_configuration reads host platform identity only and establishes no sandbox, live execution, or deployment fact.', 'POLICY', 'SENSOR', root_role_decisions=(RootRoleDecision(kind='VERIFIER', status='APPLIES', reason='env_checks.py recheck_env_checks_certificate re-derives retained environment certificates'),))
    views = tuple(row for row in _domain_context.DOMAIN_CONTEXT_OWNERSHIP_SPECS if row.object_id == "vstd-environment")
    if views != (expected,):
        raise ValueError("REVIEWED_ENV_SOURCE_VIEW_DIFFERS")
    decisions = tuple(row for row in _domain_context.DOMAIN_CONTEXT_ROLE_DECISIONS if row.object_id == "vstd-environment")
    roles = {row.role: row.status for row in decisions}
    if (len(roles) != len(decisions) or roles.get("SENSOR") != "APPLIES"
            or roles.get("MEASUREMENT") != "UNKNOWN" or roles.get("POLICY") != "APPLIES"
            or roles.get("VERIFIER") != "APPLIES"):
        raise ValueError("REVIEWED_ENV_CONTEXT_POLARITY_DIFFERS")
    return replace(expected, specializations=('MEASUREMENT', 'POLICY', 'SENSOR'),
        necessity_reason='Each ENV check replays retained process observations, configuration and installed mechanism bytes under explicit resource and allowlist policy, so the policy role must not hide inside a generic ENV owner. Retain the existing MEASUREMENT and SENSOR conservative demands. The source audit leaves retained resource MEASUREMENT UNKNOWN; the separate proposed exact digital collector classification makes SENSOR source-applicable only and does not establish any acquisition result, calibration, sampling, fault handling or host authenticity.',
        consequence_boundary='Retained records, exact selected source and named process-reported categorical fields only. No actual execution, host or producer authenticity, physical isolation, resource accuracy, calibration, observation time, uncertainty, real-time freshness or deployment fact is established.')


def _reviewed_graph_spec() -> SemanticOwnershipSpec:
    """Declare one sole physical owner; a selected namespace supplies operands.

    Empty template operands do not represent an empty or ordinary GRAPH.
    The explicit protected-layout context validator must instantiate them.
    """
    expected = _spec(
        "vstd-package-graph", "GRAPH", (
            "src/verifier/domains/contracts/graph_closure.py",
            "src/verifier/domains/contracts/graph_lineage.py",
            "src/verifier/domains/contracts/graph_order.py",
            "src/verifier/domains/contracts/graph_statics.py",
        ),
        "declared-package-graph-closure-and-order-checks",
        "Graph closure, lineage, order and statics check declared package membership and topological order; these are graph facts, not a single generic owner.",
        "Checks bind retained declarations and installed source bytes; they admit no member and assert no package publication.",
        "POLICY",
        root_role_decisions=(RootRoleDecision(
            kind="VERIFIER", status="APPLIES",
            reason="graph_closure.py recheck_graph_closure_certificate re-derives retained graph certificates"),),
    )
    views = tuple(row for row in _domain_context.DOMAIN_CONTEXT_OWNERSHIP_SPECS
                  if row.object_id == expected.object_id)
    if views != (expected,):
        raise ValueError("REVIEWED_GRAPH_SOURCE_VIEW_DIFFERS")
    return replace(expected,
        necessity_reason=(
            "These four co-resident sources check declared member, edge, closure, direct-lineage and ordering constraints for the selected package GRAPH. Its separately registered typed operand recipe covers exactly the selected namespace objects other than this graph, retaining their declared order. Membership neither grants physical ownership of member source files nor makes the aggregate every member's kind."),
        consequence_boundary=(
            "Binds a finite declaration and current checking-source bytes only. Owner metadata review preserves the existing payload, source profile, source coordinate, answers, classifications, directed member layout and representation update. It creates no member or runtime evidence and establishes no source freshness, obligation fulfillment, admission, publication or independent verification authority."))


# This new current view does not rewrite retained questions or their answers.
_HARNESS_REVIEWED_PATHS = ('extensions/languages/pyproject.toml', 'extensions/languages/src/vstd_languages/__init__.py', 'extensions/languages/src/vstd_languages/extended_batch_three.py', 'extensions/languages/src/vstd_languages/extended_batch_two.py', 'src/verifier/core/owned_process.py', 'src/verifier/core/run.py', 'src/verifier/core/run_impact.py', 'src/verifier/core/run_inspection.py', 'src/verifier/core/run_planning.py', 'src/verifier/core/run_process_observation.py', 'src/verifier/core/run_reproduction.py', 'src/verifier/core/run_support.py', 'src/verifier/core/run_validation.py', 'src/verifier/domains/contracts/harness_checks.py', 'src/verifier/domains/contracts/harness_gap_boundary.py', 'src/verifier/domains/harness.py', 'src/verifier/runtime/language_runners.py', 'src/verifier/runtime/package_harness_applicability.py')
_HARNESS_COMPONENT_VIEW_IDS = ('vstd-core-owned-process-tree', 'vstd-harness-applicability-denominator', 'vstd-harness-gap-boundary', 'vstd-harness-native-checks', 'vstd-harness-observation-surface', 'vstd-language-extended-batch-three-adapters', 'vstd-language-extended-batch-two-adapters', 'vstd-language-runner-adapters', 'vstd-language-runner-extension-package', 'vstd-language-runner-selection', 'vstd-run-harness-capture', 'vstd-run-impact-analysis', 'vstd-run-inspection-view', 'vstd-run-planning-protocol', 'vstd-run-process-observation', 'vstd-run-reproduction-protocol', 'vstd-run-support-coordinates', 'vstd-run-validation-protocol')
_HARNESS_COMPONENT_VIEW_DIGEST = 'sha256:6d7a641ce1ca9c24381435b0f36bce0d9b4f40eaa54ad4097e6dd61f6befb734'
_HARNESS_PROTECTED_LAUNCH_DIGEST = "sha256:5e9dc4950e4db3bde23ffd964cbbe757d91bdefa67143ffc51bfecc0cb4fddfc"
# Current applicability uses a separately reviewed source denominator.
_HARNESS_CURRENT_APPLICABILITY_LAUNCH_DIGEST = "sha256:67d93e150565623fe7cc38d916179a1a2973231172846a151533d9b7f8238892"
_HARNESS_STORED_SPECIALIZATIONS = ('TRANSACTION', 'MEASUREMENT', 'SENSOR', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'FINBOT')
_HARNESS_RETAINED_CLASSIFICATION_STATUSES = {'ACTOR': 'APPLIES', 'ACTUATOR': 'APPLIES', 'AGENT': 'APPLIES', 'ARCH': 'APPLIES', 'ASSET': 'UNRESOLVED', 'BENCH': 'APPLIES', 'BOT': 'APPLIES', 'COLLECTIVE': 'APPLIES', 'CONTROLLER': 'UNRESOLVED', 'DATA': 'APPLIES', 'ENV': 'APPLIES', 'EVENT': 'APPLIES', 'FINBOT': 'APPLIES', 'GRAPH': 'APPLIES', 'HARDWARE': 'APPLIES', 'HARNESS': 'APPLIES', 'HUMAN': 'APPLIES', 'HYPER': 'APPLIES', 'IDENTITY': 'APPLIES', 'LEDGER': 'DOES_NOT_APPLY', 'MARKET': 'UNRESOLVED', 'MEASUREMENT': 'APPLIES', 'MODEL': 'APPLIES', 'OWNER': 'APPLIES', 'POLICY': 'APPLIES', 'PROTOCOL': 'APPLIES', 'RECEIPT': 'APPLIES', 'ROBOT': 'UNRESOLVED', 'ROLE': 'APPLIES', 'SENSOR': 'APPLIES', 'SIM': 'APPLIES', 'SPACE': 'APPLIES', 'TIME': 'APPLIES', 'TOKEN': 'APPLIES', 'TRAIN': 'APPLIES', 'TRANSACTION': 'APPLIES', 'VERIFIER': 'APPLIES'}
_HARNESS_REVIEWED_SURFACE_VECTOR = ('file:extensions/languages/pyproject.toml', 'file:extensions/languages/src/vstd_languages/__init__.py', 'python:extensions/languages/src/vstd_languages/__init__.py:<module>', 'python:extensions/languages/src/vstd_languages/__init__.py:command', 'file:extensions/languages/src/vstd_languages/extended_batch_three.py', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:<module>', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:command', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:_remote_entry', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:_entry', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:_arguments', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:_tool', 'python-static-exec:extensions/languages/src/vstd_languages/extended_batch_three.py:_SB3_NAMESPACE.sb3_problem', 'file:extensions/languages/src/vstd_languages/extended_batch_two.py', 'python:extensions/languages/src/vstd_languages/extended_batch_two.py:<module>', 'python:extensions/languages/src/vstd_languages/extended_batch_two.py:command', 'file:src/verifier/core/owned_process.py', 'python:src/verifier/core/owned_process.py:<module>', 'python:src/verifier/core/owned_process.py:OwnedProcessResult', 'python:src/verifier/core/owned_process.py:OwnedProcessResult.streams_complete', 'python:src/verifier/core/owned_process.py:OwnedProcessAbort', 'python:src/verifier/core/owned_process.py:OwnedProcessAbort.__init__', 'python:src/verifier/core/owned_process.py:_windows_job_api', 'python:src/verifier/core/owned_process.py:_windows_job_api.BasicLimit', 'python:src/verifier/core/owned_process.py:_windows_job_api.ExtendedLimit', 'python:src/verifier/core/owned_process.py:_windows_job_api.Accounting', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.__init__', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.launch', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.direct_child_exited', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.returncode', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.terminate_owned', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.owned_members_remain', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.close', 'python:src/verifier/core/owned_process.py:PosixOwnedTree', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.__init__', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.launch', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.direct_child_exited', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.returncode', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.terminate_owned', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.owned_members_remain', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.close', 'python:src/verifier/core/owned_process.py:_poll_pause', 'python:src/verifier/core/owned_process.py:_file_size', 'python:src/verifier/core/owned_process.py:_read_prefix', 'python:src/verifier/core/owned_process.py:_await_child_end', 'python:src/verifier/core/owned_process.py:_confirm_empty', 'python:src/verifier/core/owned_process.py:_terminate', 'python:src/verifier/core/owned_process.py:run_owned_process', 'file:src/verifier/core/run.py', 'python:src/verifier/core/run.py:<module>', 'python:src/verifier/core/run.py:_digest_if_available', 'python:src/verifier/core/run.py:_implementation_inventory_digest', 'python:src/verifier/core/run.py:_assessment_context', 'python:src/verifier/core/run.py:_now_utc', 'python:src/verifier/core/run.py:_sha256_bytes', 'python:src/verifier/core/run.py:_checked_parent_process_observation', 'python:src/verifier/core/run.py:_UncertainOwnedRun', 'python:src/verifier/core/run.py:_UncertainOwnedRun.__init__', 'python:src/verifier/core/run.py:_WindowsOwnedTree', 'python:src/verifier/core/run.py:_PosixOwnedTree', 'python:src/verifier/core/run.py:_poll_pause', 'python:src/verifier/core/run.py:_await_child_end', 'python:src/verifier/core/run.py:_confirm_owned_tree_empty', 'python:src/verifier/core/run.py:_RunTreeAdapter', 'python:src/verifier/core/run.py:_RunTreeAdapter.__init__', 'python:src/verifier/core/run.py:_RunTreeAdapter.launch', 'python:src/verifier/core/run.py:_RunTreeAdapter.direct_child_exited', 'python:src/verifier/core/run.py:_RunTreeAdapter.returncode', 'python:src/verifier/core/run.py:_RunTreeAdapter.terminate_owned', 'python:src/verifier/core/run.py:_RunTreeAdapter.owned_members_remain', 'python:src/verifier/core/run.py:_RunTreeAdapter.close', 'python:src/verifier/core/run.py:_run_owned_process', 'python:src/verifier/core/run.py:_run_owned_process.factory', 'python:src/verifier/core/run.py:ArtifactRef', 'python:src/verifier/core/run.py:ArtifactRef.to_dict', 'python:src/verifier/core/run.py:ArtifactRef.from_dict', 'python:src/verifier/core/run.py:_hash_artifact', 'python:src/verifier/core/run.py:ExecutionRecord', 'python:src/verifier/core/run.py:ExecutionRecord.to_dict', 'python:src/verifier/core/run.py:EvaluatorClaim', 'python:src/verifier/core/run.py:EvaluatorClaim.to_dict', 'python:src/verifier/core/run.py:ExternalEvaluationEvidence', 'python:src/verifier/core/run.py:ExternalEvaluationEvidence.to_dict', 'python:src/verifier/core/run.py:ExternalEvaluationEvidence.from_manifest', 'python:src/verifier/core/run.py:ProvenanceLinkage', 'python:src/verifier/core/run.py:ProvenanceLinkage.to_dict', 'python:src/verifier/core/run.py:_resolve_provenance_linkage', 'python:src/verifier/core/run.py:RunClaims', 'python:src/verifier/core/run.py:RunClaims.to_dict', 'python:src/verifier/core/run.py:GenericRunReceipt', 'python:src/verifier/core/run.py:GenericRunReceipt.get_stable_payload', 'python:src/verifier/core/run.py:GenericRunReceipt.compute_and_set_digest', 'python:src/verifier/core/run.py:GenericRunReceipt.verify_digest_integrity', 'python:src/verifier/core/run.py:GenericRunReceipt.to_dict', 'python:src/verifier/core/run.py:GenericRunReceipt.save_to_directory', 'python:src/verifier/core/run.py:generate_run_receipt_markdown', 'python:src/verifier/core/run.py:_find_protected_substrate_paths', 'python:src/verifier/core/run.py:_assert_substrate_safety', 'python:src/verifier/core/run.py:capture_run', 'file:src/verifier/core/run_impact.py', 'python:src/verifier/core/run_impact.py:<module>', 'python:src/verifier/core/run_impact.py:compute_blast_radius_impacted_artifacts', 'python:src/verifier/core/run_impact.py:find_run_receipts_impacted_by_revocation', 'file:src/verifier/core/run_inspection.py', 'python:src/verifier/core/run_inspection.py:<module>', 'python:src/verifier/core/run_inspection.py:inspect_run_receipt', 'file:src/verifier/core/run_planning.py', 'python:src/verifier/core/run_planning.py:<module>', 'python:src/verifier/core/run_planning.py:load_manifest', 'python:src/verifier/core/run_planning.py:_validated_command', 'python:src/verifier/core/run_planning.py:describe_run_plan', 'python:src/verifier/core/run_planning.py:describe_run_plan.path_record', 'python:src/verifier/core/run_planning.py:describe_run_plan.artifacts', 'file:src/verifier/core/run_process_observation.py', 'python:src/verifier/core/run_process_observation.py:<module>', 'python:src/verifier/core/run_process_observation.py:ProcessObservationError', 'python:src/verifier/core/run_process_observation.py:_sha256', 'python:src/verifier/core/run_process_observation.py:_value_digest', 'python:src/verifier/core/run_process_observation.py:_canonical_copy', 'python:src/verifier/core/run_process_observation.py:_validated_declared_cwd', 'python:src/verifier/core/run_process_observation.py:_declared_cwd_portability', 'python:src/verifier/core/run_process_observation.py:_resolved_cwd_digest', 'python:src/verifier/core/run_process_observation.py:_validated_argv', 'python:src/verifier/core/run_process_observation.py:_positive_timeout', 'python:src/verifier/core/run_process_observation.py:_retention_limit', 'python:src/verifier/core/run_process_observation.py:ParentProcessLaunch', 'python:src/verifier/core/run_process_observation.py:ParentProcessLaunch.to_dict', 'python:src/verifier/core/run_process_observation.py:_new_parent_process_launch', 'python:src/verifier/core/run_process_observation.py:prepare_parent_process_observation', 'python:src/verifier/core/run_process_observation.py:begin_parent_process_observation', 'python:src/verifier/core/run_process_observation.py:_stream', 'python:src/verifier/core/run_process_observation.py:_exception_type', 'python:src/verifier/core/run_process_observation.py:_validated_error', 'python:src/verifier/core/run_process_observation.py:_cleanup_within', 'python:src/verifier/core/run_process_observation.py:_body', 'python:src/verifier/core/run_process_observation.py:seal_parent_process_observation', 'python:src/verifier/core/run_process_observation.py:observe_completed_process', 'python:src/verifier/core/run_process_observation.py:observe_timeout', 'python:src/verifier/core/run_process_observation.py:observe_output_cap_exceeded', 'python:src/verifier/core/run_process_observation.py:observe_cleanup_not_established', 'python:src/verifier/core/run_process_observation.py:observe_exit_status_unknown', 'python:src/verifier/core/run_process_observation.py:observe_launch_error', 'python:src/verifier/core/run_process_observation.py:observe_post_processing_error', 'python:src/verifier/core/run_process_observation.py:observe_indeterminate_execution_error', 'python:src/verifier/core/run_process_observation.py:observe_missing_input_no_launch', 'python:src/verifier/core/run_process_observation.py:_invalid', 'python:src/verifier/core/run_process_observation.py:_exact_keys', 'python:src/verifier/core/run_process_observation.py:_recheck_launch', 'python:src/verifier/core/run_process_observation.py:_recheck_stream', 'python:src/verifier/core/run_process_observation.py:_recheck_result', 'python:src/verifier/core/run_process_observation.py:_verified_record_digest', 'python:src/verifier/core/run_process_observation.py:_validate_record_payload', 'python:src/verifier/core/run_process_observation.py:validate_parent_process_observation', 'python:src/verifier/core/run_process_observation.py:recheck_parent_process_observation', 'file:src/verifier/core/run_reproduction.py', 'python:src/verifier/core/run_reproduction.py:<module>', 'python:src/verifier/core/run_reproduction.py:reproduce_run_receipt', 'file:src/verifier/core/run_support.py', 'python:src/verifier/core/run_support.py:<module>', 'python:src/verifier/core/run_support.py:RunError', 'python:src/verifier/core/run_support.py:RunOutcome', 'python:src/verifier/core/run_support.py:DeterminismDeclaration', 'file:src/verifier/core/run_validation.py', 'python:src/verifier/core/run_validation.py:<module>', 'python:src/verifier/core/run_validation.py:_parent_process_receipt_binding_errors', 'python:src/verifier/core/run_validation.py:_rebuild_stable_payload_from_dict', 'python:src/verifier/core/run_validation.py:_missing_fields', 'python:src/verifier/core/run_validation.py:_unexpected_fields', 'python:src/verifier/core/run_validation.py:_run_payload_errors', 'python:src/verifier/core/run_validation.py:is_generic_run_receipt', 'python:src/verifier/core/run_validation.py:validate_run_receipt', 'file:src/verifier/domains/contracts/harness_checks.py', 'python:src/verifier/domains/contracts/harness_checks.py:<module>', 'python:src/verifier/domains/contracts/harness_checks.py:_check', 'python:src/verifier/domains/contracts/harness_checks.py:scope', 'python:src/verifier/domains/contracts/harness_checks.py:registration', 'python:src/verifier/domains/contracts/harness_checks.py:proposition_digest', 'python:src/verifier/domains/contracts/harness_checks.py:HarnessDescriptor', 'python:src/verifier/domains/contracts/harness_checks.py:HarnessDescriptor.CERTIFICATE_VERSION', 'python:src/verifier/domains/contracts/harness_checks.py:HarnessDescriptor.PROPOSITION_DIGEST', 'python:src/verifier/domains/contracts/harness_checks.py:HarnessChecksError', 'python:src/verifier/domains/contracts/harness_checks.py:_record', 'python:src/verifier/domains/contracts/harness_checks.py:_hash', 'python:src/verifier/domains/contracts/harness_checks.py:mechanism_digest', 'python:src/verifier/domains/contracts/harness_checks.py:_policy', 'python:src/verifier/domains/contracts/harness_checks.py:harness_checks_policy', 'python:src/verifier/domains/contracts/harness_checks.py:_limits', 'python:src/verifier/domains/contracts/harness_checks.py:_request', 'python:src/verifier/domains/contracts/harness_checks.py:harness_checks_request', 'python:src/verifier/domains/contracts/harness_checks.py:_evaluate', 'python:src/verifier/domains/contracts/harness_checks.py:_parameters', 'python:src/verifier/domains/contracts/harness_checks.py:_HarnessChecksMechanism', 'python:src/verifier/domains/contracts/harness_checks.py:_HarnessChecksMechanism.__init__', 'python:src/verifier/domains/contracts/harness_checks.py:_HarnessChecksMechanism.evaluate', 'python:src/verifier/domains/contracts/harness_checks.py:_build', 'python:src/verifier/domains/contracts/harness_checks.py:build_harness_checks_certificate', 'python:src/verifier/domains/contracts/harness_checks.py:recheck_harness_checks_certificate', 'file:src/verifier/domains/contracts/harness_gap_boundary.py', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:<module>', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:HarnessGapBoundaryError', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:registration', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:HarnessGapBoundaryDescriptor', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_record', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_hash', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:mechanism_digest', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_policy', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:harness_gap_boundary_policy', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_limits', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_request', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:harness_gap_boundary_request', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_evaluate', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_parameters', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_HarnessGapBoundaryMechanism', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_HarnessGapBoundaryMechanism.__init__', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_HarnessGapBoundaryMechanism.evaluate', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_build', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:build_harness_gap_boundary_certificate', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:recheck_harness_gap_boundary_certificate', 'file:src/verifier/domains/harness.py', 'python:src/verifier/domains/harness.py:<module>', 'python:src/verifier/domains/harness.py:surface', 'python:src/verifier/domains/harness.py:effect_surface', 'python:src/verifier/domains/harness.py:transcript', 'python:src/verifier/domains/harness.py:evaluate', 'file:src/verifier/runtime/language_runners.py', 'python:src/verifier/runtime/language_runners.py:<module>', 'python:src/verifier/runtime/language_runners.py:_single_message', 'python:src/verifier/runtime/language_runners.py:_resource_blocker', 'python:src/verifier/runtime/language_runners.py:_contract_blocker', 'python:src/verifier/runtime/language_runners.py:_ToolIdentityUnknown', 'python:src/verifier/runtime/language_runners.py:_classify', 'python:src/verifier/runtime/language_runners.py:_identity', 'python:src/verifier/runtime/language_runners.py:_walk', 'python:src/verifier/runtime/language_runners.py:_root_holds_identity', 'python:src/verifier/runtime/language_runners.py:_path_search', 'python:src/verifier/runtime/language_runners.py:_held_digest', 'python:src/verifier/runtime/language_runners.py:_open_held_executable', 'python:src/verifier/runtime/language_runners.py:_TrustedTool', 'python:src/verifier/runtime/language_runners.py:_TrustedTool.__init__', 'python:src/verifier/runtime/language_runners.py:_TrustedTool.still_bound', 'python:src/verifier/runtime/language_runners.py:_TrustedTool.describe', 'python:src/verifier/runtime/language_runners.py:_TrustedTool.close', 'python:src/verifier/runtime/language_runners.py:_trusted_executable', 'python:src/verifier/runtime/language_runners.py:_vet_tool', 'python:src/verifier/runtime/language_runners.py:_observe_subject', 'python:src/verifier/runtime/language_runners.py:_no_cwd_exe_search', 'python:src/verifier/runtime/language_runners.py:_StaticExtension', 'python:src/verifier/runtime/language_runners.py:_StaticExtension.load', 'python:src/verifier/runtime/language_runners.py:_extensions', 'python:src/verifier/runtime/language_runners.py:_sandbox_extensions', 'python:src/verifier/runtime/language_runners.py:language_catalog', 'python:src/verifier/runtime/language_runners.py:detect_languages', 'python:src/verifier/runtime/language_runners.py:sandbox_requirements', 'python:src/verifier/runtime/language_runners.py:_observed_parent_process_started', 'python:src/verifier/runtime/language_runners.py:_integrity', 'python:src/verifier/runtime/language_runners.py:_bound_observation', 'python:src/verifier/runtime/language_runners.py:_assess_runner', 'python:src/verifier/runtime/language_runners.py:_blocker_guidance', 'python:src/verifier/runtime/language_runners.py:_outcome_guidance', 'python:src/verifier/runtime/language_runners.py:_with_guidance', 'python:src/verifier/runtime/language_runners.py:_scope', 'python:src/verifier/runtime/language_runners.py:assess_runner', 'python:src/verifier/runtime/language_runners.py:_render_failure', 'python:src/verifier/runtime/language_runners.py:add_runner_parsers', 'python:src/verifier/runtime/language_runners.py:_dump', 'python:src/verifier/runtime/language_runners.py:handle_runner_command', 'file:src/verifier/runtime/package_harness_applicability.py', 'python:src/verifier/runtime/package_harness_applicability.py:<module>', 'python:src/verifier/runtime/package_harness_applicability.py:_digest', 'python:src/verifier/runtime/package_harness_applicability.py:mechanism_digest', 'python:src/verifier/runtime/package_harness_applicability.py:report_digest', 'python:src/verifier/runtime/package_harness_applicability.py:_seal', 'python:src/verifier/runtime/package_harness_applicability.py:_manifest_owner', 'python:src/verifier/runtime/package_harness_applicability.py:denominator_document', 'python:src/verifier/runtime/package_harness_applicability.py:declarations_from_manifest_owner', 'python:src/verifier/runtime/package_harness_applicability.py:integration_findings', 'python:src/verifier/runtime/package_harness_applicability.py:_discovery_issue_unavailable', 'python:src/verifier/runtime/package_harness_applicability.py:assess_selected_repository', 'python:src/verifier/runtime/package_harness_applicability.py:_call_digest', 'python:src/verifier/runtime/package_harness_applicability.py:_ast_digest', 'python:src/verifier/runtime/package_harness_applicability.py:_identity', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.__init__', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._scope', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._issue', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._lookup', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._is_tainted', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._resolve', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._module_reference', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._dynamic_process_callee', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._multiprocessing_start', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._bind_name', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._bind', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_Import', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_ImportFrom', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_Assign', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_AnnAssign', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_NamedExpr', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_Call', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._branch_state', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._restore_branch_state', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._visit_branch', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._merge_branch_states', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_If', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._definition_scope', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._visit_function', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_FunctionDef', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_AsyncFunctionDef', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_ClassDef', 'python:src/verifier/runtime/package_harness_applicability.py:_parse_python', 'python:src/verifier/runtime/package_harness_applicability.py:_worker_literal', 'python:src/verifier/runtime/package_harness_applicability.py:discover_repository', 'python:src/verifier/runtime/package_harness_applicability.py:declarations_from_discovery', 'python:src/verifier/runtime/package_harness_applicability.py:_declaration_issues', 'python:src/verifier/runtime/package_harness_applicability.py:refresh_source_bindings', 'python:src/verifier/runtime/package_harness_applicability.py:assess_repository', 'python:src/verifier/runtime/package_harness_applicability.py:_frozen', 'python-binding:src/verifier/core/run_process_observation.py:CLAIM_BOUNDARY', 'python-export:src/verifier/core/run_process_observation.py:CLAIM_BOUNDARY', 'python-binding:src/verifier/core/run_process_observation.py:DEFAULT_STDERR_RETENTION_LIMIT_BYTES', 'python-export:src/verifier/core/run_process_observation.py:DEFAULT_STDERR_RETENTION_LIMIT_BYTES', 'python-binding:src/verifier/core/run_process_observation.py:DEFAULT_STDOUT_RETENTION_LIMIT_BYTES', 'python-export:src/verifier/core/run_process_observation.py:DEFAULT_STDOUT_RETENTION_LIMIT_BYTES', 'python-export:src/verifier/core/run_process_observation.py:ParentProcessLaunch', 'python-export:src/verifier/core/run_process_observation.py:ProcessObservationError', 'python-binding:src/verifier/core/run_process_observation.py:SCHEMA_VERSION', 'python-export:src/verifier/core/run_process_observation.py:SCHEMA_VERSION', 'python-binding:src/verifier/core/run_process_observation.py:OWNED_TREE_CLEANUP', 'python-export:src/verifier/core/run_process_observation.py:OWNED_TREE_CLEANUP', 'python-binding:src/verifier/core/run_process_observation.py:UNOBSERVED', 'python-export:src/verifier/core/run_process_observation.py:UNOBSERVED', 'python-export:src/verifier/core/run_process_observation.py:begin_parent_process_observation', 'python-export:src/verifier/core/run_process_observation.py:observe_cleanup_not_established', 'python-export:src/verifier/core/run_process_observation.py:observe_completed_process', 'python-export:src/verifier/core/run_process_observation.py:observe_exit_status_unknown', 'python-export:src/verifier/core/run_process_observation.py:observe_indeterminate_execution_error', 'python-export:src/verifier/core/run_process_observation.py:observe_launch_error', 'python-export:src/verifier/core/run_process_observation.py:observe_missing_input_no_launch', 'python-export:src/verifier/core/run_process_observation.py:observe_output_cap_exceeded', 'python-export:src/verifier/core/run_process_observation.py:observe_post_processing_error', 'python-export:src/verifier/core/run_process_observation.py:observe_timeout', 'python-export:src/verifier/core/run_process_observation.py:prepare_parent_process_observation', 'python-export:src/verifier/core/run_process_observation.py:recheck_parent_process_observation', 'python-export:src/verifier/core/run_process_observation.py:seal_parent_process_observation', 'python-export:src/verifier/core/run_process_observation.py:validate_parent_process_observation', 'python-binding:src/verifier/domains/contracts/harness_checks.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/harness_checks.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/harness_checks.py:CHECKS', 'python-export:src/verifier/domains/contracts/harness_checks.py:CHECKS', 'python-binding:src/verifier/domains/contracts/harness_checks.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/harness_checks.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/harness_checks.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/harness_checks.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/harness_checks.py:registration', 'python-export:src/verifier/domains/contracts/harness_checks.py:scope', 'python-export:src/verifier/domains/contracts/harness_checks.py:HarnessDescriptor', 'python-export:src/verifier/domains/contracts/harness_checks.py:HarnessChecksError', 'python-export:src/verifier/domains/contracts/harness_checks.py:harness_checks_policy', 'python-export:src/verifier/domains/contracts/harness_checks.py:harness_checks_request', 'python-export:src/verifier/domains/contracts/harness_checks.py:build_harness_checks_certificate', 'python-export:src/verifier/domains/contracts/harness_checks.py:recheck_harness_checks_certificate', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:COORDINATE', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:COORDINATE', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:REQUEST_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:REQUEST_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:POLICY_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:POLICY_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:EVIDENCE_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:MECHANISM_ID', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:MECHANISM_ID', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:SCOPE', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:SCOPE', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:HarnessGapBoundaryDescriptor', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:HarnessGapBoundaryError', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:registration', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:mechanism_digest', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:harness_gap_boundary_policy', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:harness_gap_boundary_request', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:build_harness_gap_boundary_certificate', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:recheck_harness_gap_boundary_certificate')
# The current source adds two definitions at the existing call-digest boundary.
# Preserve every earlier surface in its original order for historical review.
_HARNESS_AST_SOURCE = "src/verifier/runtime/package_harness_applicability.py"
_HARNESS_AST_SOURCE_DIGEST = "sha256:57a0da17cfeb5570cef4cf8cb23fb717405a4a182fdc66b32b955ddf3e8178be"
_HARNESS_AST_ANCHOR = _HARNESS_REVIEWED_SURFACE_VECTOR.index("python:" + _HARNESS_AST_SOURCE + ":_call_digest")
_HARNESS_CURRENT_APPLICABILITY_SURFACES = (
    *_HARNESS_REVIEWED_SURFACE_VECTOR[:_HARNESS_AST_ANCHOR],
    "python:" + _HARNESS_AST_SOURCE + ":location_free_python_ast_bytes",
    "python:" + _HARNESS_AST_SOURCE + ":location_free_python_ast_bytes.render",
    *_HARNESS_REVIEWED_SURFACE_VECTOR[_HARNESS_AST_ANCHOR:],
)


def _review_current_harness_surfaces(root: Path, selected: object) -> list[str]:
    """Carry the exact historical or current vector through the reviewed source change."""
    if (type(selected) is not list or tuple(selected) not in (
            _HARNESS_REVIEWED_SURFACE_VECTOR, _HARNESS_CURRENT_APPLICABILITY_SURFACES)
            or "sha256:" + hashlib.sha256((root / _HARNESS_AST_SOURCE).read_bytes()).hexdigest() != _HARNESS_AST_SOURCE_DIGEST):
        raise ValueError("HARNESS_CURRENT_APPLICABILITY_SURFACES_DIFFER")
    return list(_HARNESS_CURRENT_APPLICABILITY_SURFACES)


HARNESS_COMPOUND_CONTEXT_UNKNOWNS = (
    ("AGENT", "UNKNOWN", "Component declarations concern different represented subjects. Supporting agent-profile programs does not by itself establish that this compound is an agent instance. All retained agent demands remain present."),
)


def _reviewed_harness_spec() -> SemanticOwnershipSpec:
    """One compound physical source owner; no launch or fulfillment assertion."""
    return _spec(
        "vstd-harness", "HARNESS", _HARNESS_REVIEWED_PATHS,
        "verification-harness",
        "These eighteen co-resident sources jointly declare selected launches, construct runner commands, own bounded process lifetimes, retain observations, validate receipts, reproduce runs and recheck selected observation certificates. Their component mechanisms remain separately described as nonowning views.",
        "Source scope and current metadata only. Preserve every selected launch row, all conservative classifications and obligations, and every unresolved question. No launch reachability, external effect, physical measurement, confinement, agency, whole-harness conformance or permission follows.",
        *_HARNESS_STORED_SPECIALIZATIONS,
        root_role_decisions=(RootRoleDecision(
            "VERIFIER", "APPLIES",
            "The compound contains the actual run-receipt validation and selected native harness-certificate rechecking entrypoints. This source-functional checking role neither authenticates observations nor establishes correctness of the selected intent or whole-harness conformance."
        ),),
    )


def _reviewed_harness_component_views() -> tuple[SemanticOwnershipSpec, ...]:
    """Retain complete source declarations; never turn them into physical splits."""
    rows = tuple(sorted((row for row in (
        *_domain_systems.DOMAIN_SYSTEMS_OWNERSHIP_SPECS,
        *_current_untracked.CURRENT_UNTRACKED_OWNERSHIP_SPECS,
    ) if row.object_id in _HARNESS_COMPONENT_VIEW_IDS), key=lambda row: row.object_id))
    if len(rows) != 18 or tuple(row.object_id for row in rows) != _HARNESS_COMPONENT_VIEW_IDS:
        raise ValueError("HARNESS_COMPOUND_COMPONENT_SELECTION_DIFFERS")
    raw = json.dumps([asdict(row) for row in rows], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    if "sha256:" + hashlib.sha256(raw).hexdigest() != _HARNESS_COMPONENT_VIEW_DIGEST:
        raise ValueError("HARNESS_COMPOUND_COMPONENT_FULL_SPEC_DIFFERS")
    if set(path for row in rows for path in row.owned_paths) != set(_HARNESS_REVIEWED_PATHS):
        raise ValueError("HARNESS_COMPOUND_COMPONENT_PATHS_DIFFER")
    return rows


def _protected_harness_source_context(spec: SemanticOwnershipSpec, namespace_document: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return the existing fully independent selected-context projection."""
    return _harness_source_context(spec, namespace_document, retain_context=True)


def _validate_harness_source_context(
    spec: SemanticOwnershipSpec,
    namespace_document: Mapping[str, Any] | None,
    *,
    current_applicability_root: Path | None = None,
) -> None:
    """Require complete fresh context checks without returning borrowed aliases.

    Only the source catalog uses this route. It grants no review, ownership,
    source freshness, fulfillment or reusable normalized-input authority.
    """
    _harness_source_context(
        spec, namespace_document, retain_context=False,
        current_applicability_root=current_applicability_root,
    )


def _harness_source_context(
    spec: SemanticOwnershipSpec,
    namespace_document: Mapping[str, Any] | None,
    *,
    retain_context: bool,
    current_applicability_root: Path | None = None,
) -> dict[str, Any]:
    """Validate the historical context or freshly check current applicability."""
    from copy import deepcopy
    from verifier.runtime import namespace_manifest, package_harness_applicability
    if spec != _reviewed_harness_spec() or not isinstance(namespace_document, dict):
        raise ValueError("HARNESS_OWNER_SELECTED_CONTEXT_REQUIRED")
    raw_namespace = namespace_document.get("namespace")
    if type(raw_namespace) is not dict or raw_namespace.get("schema_version") not in {namespace_manifest.SCHEMA, namespace_manifest.COMPACT_SCHEMA}:
        raise ValueError("HARNESS_OWNER_SUPPORTED_CONTEXT_REQUIRED")
    if retain_context or raw_namespace["schema_version"] == namespace_manifest.COMPACT_SCHEMA:
        namespace = namespace_manifest.normalize_manifest(raw_namespace)
    else:
        # The official inline normalizer performs this same complete semantic
        # validation before its deepcopy. The catalog discards the context;
        # borrow only during these synchronous checks and return no aliases.
        namespace_manifest.validate_manifest(raw_namespace)
        namespace = raw_namespace
    rows = namespace.get("objects")
    if type(rows) is not list or any(type(row) is not dict for row in rows):
        raise ValueError("HARNESS_OWNER_SELECTED_ROWS_INVALID")
    selected = [row for row in rows if row.get("object_id") == spec.object_id]
    if len(selected) != 1:
        raise ValueError("HARNESS_OWNER_SELECTED_INSTANCE_REQUIRED")
    row = selected[0]
    raw_selected = [row for row in raw_namespace["objects"] if row.get("object_id") == spec.object_id]
    if len(raw_selected) != 1:
        raise ValueError("HARNESS_OWNER_SELECTED_INSTANCE_REQUIRED")
    payload = row.get("payload")
    if (row.get("kind") != "HARNESS" or row.get("operands") != {}
            or row.get("specializations") != list(_HARNESS_STORED_SPECIALIZATIONS)
            or tuple(row.get("surfaces", ())) != (
                _HARNESS_REVIEWED_SURFACE_VECTOR if current_applicability_root is None
                else _HARNESS_CURRENT_APPLICABILITY_SURFACES)
            or type(row.get("classification")) is not dict or len(row["classification"]) != 37
            or any(type(answer) is not dict for answer in row["classification"].values())
            or {kind: answer.get("status") for kind, answer in row["classification"].items()} != _HARNESS_RETAINED_CLASSIFICATION_STATUSES
            or type(payload) is not dict or set(payload) != {"representation_role", "direct_launch_denominator"}
            or payload["representation_role"] != "verification-harness"):
        raise ValueError("HARNESS_OWNER_PROTECTED_LAYOUT_DIFFERS")
    declarations = package_harness_applicability.declarations_from_manifest_owner(row)
    # The current path admits the 46-row denominator and, only through its exact
    # reviewed successor digest below, the 47-row MODEL-3.2 Linux addition.
    expected_counts = {45} if current_applicability_root is None else {46, 47}
    if (declarations is None or len(declarations) not in expected_counts
            or package_harness_applicability.denominator_document(declarations) != payload["direct_launch_denominator"]):
        raise ValueError("HARNESS_OWNER_LAUNCH_DENOMINATOR_DIFFERS")
    protected = json.dumps(payload["direct_launch_denominator"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    expected_launch_digest = (
        _HARNESS_PROTECTED_LAUNCH_DIGEST if current_applicability_root is None
        else _HARNESS_CURRENT_APPLICABILITY_LAUNCH_DIGEST
    )
    observed_launch_digest = "sha256:" + hashlib.sha256(protected).hexdigest()
    if current_applicability_root is not None:
        from verifier.runtime import package_manifest_migration as migration

        reviewed_successor = {
            "sha256:f2e54ea7968e4863b4b33492f809a0a1902af817f9a50c2e6f719017ebe14f75":
                migration._WINDOWS_FIXTURE_LAUNCH_VIEW,
            "sha256:dffb8a2520c60a0754c88eb49ee5a1076b662c1cffe5686bf97627c5d70ed212":
                migration._WORKER_LIVENESS_LAUNCH_VIEW,
            "sha256:23f0f41bfb75542debb7d2be5aaf26d49934a3da0fda42e535f235b74493edfb":
                ('sha256:1f94697f12e1ea5b819cb446cb4c4cab73f3a8dda01e44111e9a3b11c2d499a5', 'sha256:120a41ec3fdb3cf14e7f658631a79b84160c9843b0b2840f5922192f2e0ffea0'),
            "sha256:d2ae7b76ac55e96e56535b47d0b1d2cbad5a42e1ed2e39313453f0644d362f63": (
                "sha256:6bac60194598cc4b66df359013b8d0b39fbd09ecd257dc86222d4e7f8d3f8164",
                "sha256:cba5ca4ac1f3794539f9fa9f838990bafc1ea87b63ca3caf3cf80d486e4d7cfd",
            ),
            'sha256:c61be25b04a16931b6863ae785d1cf5aebe1220604ca4438bc2a1a9e2ecda555':
                migration._MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW,
            "sha256:57cca01291562d355ddd624d262a5de00a541a82576479c3ac110c69d15db204":
                migration._FIXTURE_DOCUMENTARY_COHORT_LAUNCH_VIEW,
            "sha256:460bc19708272adb950940f8de03fe976971d0882ac2d169b910f8567cefaed9":
                migration._FIXTURE_NO_LINK_DOCUMENTARY_LAUNCH_VIEW,
            "sha256:cd8a069212094b939d5c53e662b5a5b1ab8193bf5729d733c762b25b487174ba":
                migration._FIXTURE_RETAINED_FACET_DOCUMENTARY_LAUNCH_VIEW,
            "sha256:f615d07195d73982702c9321b88d7b81e385a877801c4eb972fe8563307c95c3":
                migration._FIXTURE_PAGES_SCHEMA_LAUNCH_VIEW,
            "sha256:9383d01b0691f63360c41d6a4e626357f4c1a9db78e2f27846743cd53cb9742d":
                migration._FIXTURE_PAGES_ONLY_LAUNCH_VIEW,
            "sha256:6db8b2bb53bf3379491118a227d73b5fe9955c06d2b6e41faf57340fa9054e83":
                migration._R26_PAGES_MARKER_FIXTURE_ADMISSION_LAUNCH_VIEW,
            "sha256:c323e8d67a775bdb7dd8ff5950bb545de2c84b264050ea23841227f09c65fde9":
                migration._R26_DOCUMENTARY_ADMISSION_HANDOFF_LAUNCH_VIEW,
            # Exact fixture-ledger / fixture-only exchange successor; all 46 call
            # coordinates and annotations match the predecessor; only two source
            # bindings changed. The complete owner/update pair must match, and the
            # fresh source-binding check below remains mandatory.
            "sha256:a9dcd7b1909c1e866d6e931b88413ea19ac5c6484038b62810fb82788113eef7": (
                "sha256:5a9dba3ef016a0eead590cec53743479d2b62dbee42b06e98a796fc90cdce502",
                "sha256:0a4f67a48e627f6d03cadd13080121ac4f81de8cb02bf2667055b3b6160ed5ca",
            ),
            "sha256:4f44a05317f0099292275050ccf92f7b86b075f52b4b2ff08630ed8291a7a832": (
                "sha256:62a9f148c0c8e558e15d2cb84d7c61578abd2855a35c50a82e2ee83877f245de",
                "sha256:e4f2ef84dff940ab7b9a5254216100cc3c1bca1c7a6ec30fa254e02c4c3e1183",
            ),
            "sha256:1789bf090cad4911510fbcc8d20f3daf8fc958447e2f1220c54725c8643161bd":
                migration._RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW,
            "sha256:7d0672f6250f7d0e31bb351558b2576c0edfe66c8767ad3a9d2d9a32a17e98fc":
                migration._RELEASE_200_MARKER_LINEAGE_LAUNCH_VIEW,
            # Polish 4: namespace admission accepts the Tier 4 ledger epoch and
            # the fixture ledger read accepts the 64 MiB live root ledger; every
            # launch call is unchanged and only the fixture git launch moved.
            "sha256:9b80fdff89502f9a16fb6d822c9cbe8711740bdacde8af0274e6a3d9c2b572ad":
                migration._PACKAGE_POLISH_4_ADMISSION_LAUNCH_VIEW,
            # The manifest names its source by content: tier-zero assessment validates it
            # against that coordinate while the estate keeps observing the commit. Only
            # tier_zero.py's syntax and bytes changed; its one launch call and line did not.
            "sha256:77fad68f82faf968329c109af5f697a9baf26f43091ac66e6597482546c051f0":
                migration._PACKAGE_CONTENT_COORDINATE_LAUNCH_VIEW,
            # The Tier 4 import-closure reasons epoch: namespace admission and the
            # fixture ledger read accept it; every launch call and line is unchanged.
            "sha256:a4dc75b884e4b652f93b8a196fad8e29fc1559586daae39e66a2039789041c96":
                migration._PACKAGE_TIER4_CLOSURE_REASON_LAUNCH_VIEW,
            # The MODEL-3.2 Linux backend adds its one reviewed launch (47 rows);
            # every other launch identity, call and annotation is unchanged.
            "sha256:d995fee6838ce3911327b0fdbc39baf36322df72c03a409b54581ad83002056a":
                migration._PACKAGE_MODEL_HARDWARE_LINUX_LAUNCH_VIEW,
        }.get(observed_launch_digest)
        if reviewed_successor is not None:
            selected = migration._selected_retained_harness(namespace_document)
            if selected is not None and tuple(map(migration.value_digest, selected)) == reviewed_successor:
                expected_launch_digest = observed_launch_digest
    if observed_launch_digest != expected_launch_digest:
        raise ValueError("HARNESS_OWNER_SELECTED45_CHANGED")
    _reviewed_harness_component_views()
    legacy_reason = "Retained package role: verification-harness. Source ownership enumerates its representation; operational truth remains a higher-tier question."
    current_reason = spec.necessity_reason + " Boundary: " + spec.consequence_boundary
    state = "LEGACY" if row.get("reason") == legacy_reason else "CURRENT" if row.get("reason") == current_reason else None
    if state is None:
        raise ValueError("HARNESS_OWNER_REASON_DIFFERS")
    if current_applicability_root is not None:
        # Recompute the complete statically selected launch inventory with the
        # installed checker. Exact equality includes raw bytes, call and file
        # syntax, extraction location, container and retained annotations.
        current = package_harness_applicability.refresh_source_bindings(
            current_applicability_root, declarations,
        )
        if current != declarations:
            raise ValueError("HARNESS_CURRENT_APPLICABILITY_SOURCE_DIFFERS")
    if not retain_context:
        return {}
    return {"row": row, "raw_row": deepcopy(raw_selected[0]), "namespace": namespace, "spec": spec, "metadata_state": state, "launch_count": len(declarations),
             "context_unknowns": HARNESS_COMPOUND_CONTEXT_UNKNOWNS}


REVIEWED_RETAINED_OWNER_SPECS = (
    _spec(
        'vstd-space', 'SPACE', (
            'src/verifier/domains/contracts/space_closure.py',
            'src/verifier/domains/contracts/space_layout.py',
            'src/verifier/domains/contracts/space_migration.py',
        ),
        'Finite retained logical byte-partition layouts, migration maps and extent-coverage certificates.',
        'These sources build and recheck exact selected SPACE certificates for aligned nonoverlapping byte layouts, length-preserving partition remaps and complete declared extent coverage.',
        'Coordinates and extents are logical bytes. Checks establish no physical allocation, data movement, access isolation, privacy, whole-slot closure or fulfillment of unrelated namespace obligations.',
        'POLICY',
    ),
    _spec(
        'vstd-event', 'EVENT', (
            'src/verifier/domains/contracts/event_closure.py',
            'src/verifier/domains/contracts/event_dispatch.py',
            'src/verifier/domains/contracts/event_prerequisites.py',
        ),
        'Finite retained declared event prerequisites, dispatch and acknowledgment logs, and selected-head log-closure certificates.',
        'These sources build and recheck selected EVENT certificates by validating payload commitments, ordered declared handler and state records, and exact prerequisite-cone log coverage.',
        'Retained declarations and log consistency establish no actual event occurrence, transport or handler execution, physical causality, time or space operand truth, whole-slot closure or unrelated obligation fulfillment.',
        'POLICY',
        operands=(('meaning', ('vstd-package-object',)), ('space', ('vstd-space',)), ('time', ('vstd-time',))),
    ),
    _spec(
        'vstd-time', 'TIME', (
            'src/verifier/domains/contracts/time_closure.py',
            'src/verifier/domains/contracts/time_order.py',
            'src/verifier/domains/contracts/time_strict.py',
        ),
        'Finite retained samples, strict ordering and selected inventory closure on one declared microsecond clock.',
        'These sources build and recheck selected TIME certificates for nondecreasing retained sample order, stricter adjacent order and exact externally selected sample-inventory coverage.',
        'Instants use declared-clock microseconds. Checks establish no physical-clock authenticity, calibration, cross-clock synchronization, physical duration, causality, sampling completeness, whole-slot closure or unrelated obligation fulfillment.',
        'POLICY',
    ),
    SemanticOwnershipSpec(
        object_id='vstd-hypergraph', primary_kind='HYPER',
        specializations=('POLICY',), owned_paths=('src/verifier/domains/contracts/hyper_closure.py', 'src/verifier/domains/contracts/hyper_composed_ceiling.py', 'src/verifier/domains/contracts/hyper_unknown_absorption.py'),
        representation_role='Finite selected composite-object cones and direct-operand certificate replay.',
        necessity_reason='These three sources bind selected HYPER records to exact finite declared operand collections, replay selected direct-child certificates, absorb UNKNOWN outcomes and limit declared depth to the weakest uninterrupted selected operand-tier prefix.',
        consequence_boundary='Declared finite records and selected replay only. No mathematical or physical completeness, full object-profile depth, unselected child truth, strength order, associativity, governance, privacy, consent, security, authority or whole-tier conformance. Operand kinds remain separate.',
        operands=(('subjects', ('vstd-package-object', 'verifier-core-self')),),
    ),
    _spec(
        'vstd-owner', 'OWNER', ('src/verifier/domains/contracts/owner_eligibility.py', 'src/verifier/domains/contracts/owner_forks.py', 'src/verifier/domains/contracts/owner_replay.py', 'src/verifier/domains/owner.py'),
        'Finite declared holding scopes, retained conveyance replay and fork detection without adjudication.',
        'These four sources describe holder-to-object consequence limbs and bind selected OWNER records to typed actor/object operands, retained instruments, ordered transfer/delegation/revocation replay, declared hardware eligibility and exhaustive retained fork reporting.',
        'No legal title, lien, issuer authority, consent, personhood, actual enforcement, physical containment, natural-person accountability floor, adjudicated winning fork or whole-tier conformance. Current OWNER-3.1 hardware eligibility is distinct from legacy OWNER-3.1 verdict independence; the latter remains unavailable without the held certificate. Declared order positions are dimensionless, not observed physical time.',
        'ASSET', 'POLICY', 'PROTOCOL',
        operands=(('actor', ('vstd-actor',)), ('object', ('vstd-package-object',))),
    ),
    _spec(
        'vstd-training', 'TRAIN', ('src/verifier/domains/contracts/train_accumulation.py', 'src/verifier/domains/contracts/train_checks.py', 'src/verifier/domains/contracts/train_data_bridge.py', 'src/verifier/domains/train.py'),
        'Finite retained training traces, selected batch-view bridges and two-order binary64 addition bounds.',
        'These four sources bind retained configurations, checkpoint and event commitments, selected numerical training or optimizer replay, exact retained TRAIN-to-DATA batch relations and a bounded comparison of two retained addition trees.',
        'Checking-host binary64 and supported selected dense-network/tolerance contracts only. No actual training execution, historical batch consumption, executed reduction order, accelerator or distributed arithmetic, unretained history, generalization, hardware observation, whole-tier conformance or authority. Referenced dataset, event, architecture, model, benchmark and hardware roles stay separate.',
        'POLICY',
        operands=(('arch', ('vstd-architecture',)), ('bench', ('vstd-benchmark',)), ('data', ('vstd-data',)), ('events', ('vstd-event',))),
    ),
    _spec(
        'vstd-identity', 'IDENTITY', (
            'src/verifier/domains/contracts/identity_lifecycle.py',
            'src/verifier/domains/contracts/identity_lifecycle_replay.py',
            'src/verifier/domains/contracts/identity_occupancy.py',
            'src/verifier/domains/contracts/identity_presentation.py',
            'src/verifier/domains/contracts/identity_scope.py',
            'src/verifier/domains/identity.py',
        ),
        'Finite declared bearer-to-role occupancy, scope, lifecycle and signed presentation checks over retained identity records.',
        'These six sources check exact declared ACTOR, ROLE and COLLECTIVE object bindings, selected IDENTITY scope, ordered lifecycle and presentation records, signatures and bounded certificate replay under explicit POLICY and PROTOCOL roles.',
        'Retained consistency establishes no living bearer or issuer authenticity, role authority, independent clock observation, consent, privacy, live occupancy, physical enforcement, CONTROLLER closure, whole-slot closure or unrelated obligation fulfillment. Existing UNRESOLVED and NOT_ESTABLISHED answers remain unchanged.',
        'POLICY', 'PROTOCOL',
        operands=(('actor', ('vstd-actor',)), ('role', ('vstd-role',))),
    ),
    _spec(
        'vstd-actor', 'ACTOR', ('src/verifier/domains/actor.py', 'src/verifier/domains/contracts/actor_closure.py', 'src/verifier/domains/contracts/actor_decision_record.py', 'src/verifier/domains/contracts/actor_replay.py'),
        'accountable party whose attributed decisions are bound to one actor identifier',
        'Identity, delegation, witness accountability, attribution and retention are checked over four owned sources.',
        'Attribution and witness admission only; decision truth, personhood, non-transferable accountability and instrument execution are not claimed.',
        *('ACTUATOR', 'ASSET', 'CONTROLLER', 'FINBOT', 'LEDGER', 'MARKET', 'MEASUREMENT', 'POLICY', 'PROTOCOL', 'ROBOT', 'SENSOR', 'TRANSACTION'),
        operands=(('representation', ('vstd-human',)), ('root_human', ('vstd-human',))),
        root_role_decisions=(RootRoleDecision(kind='VERIFIER', status='APPLIES', reason="actor.py evaluate, under check == 'identity', refutes an overlapping boundary through the executable test `actor_components & instrument_components` and a self-instrument declaration through `actor_id in instrument_components`, so the identity check is a native verifier of its boundary."),),
    ),
    _spec(
        'vstd-agent', 'AGENT', ('src/verifier/domains/agent.py', 'src/verifier/domains/contracts/agent_ceiling_fixity.py', 'src/verifier/domains/contracts/agent_checks.py'),
        'open-ended trajectory of observations, decisions and tool invocations bounded by a bound harness ceiling',
        'The agent module and its contracts bind every trajectory, action and claim to records the bound harness retained.',
        'Observation ceiling and retained-record binding only; live execution, physical isolation and real effects are not established.',
        *('ACTUATOR', 'ASSET', 'CONTROLLER', 'FINBOT', 'LEDGER', 'MARKET', 'MEASUREMENT', 'POLICY', 'PROTOCOL', 'ROBOT', 'SENSOR', 'TRANSACTION'),
        operands=(('env', ('vstd-environment',)), ('harness', ('vstd-harness',)), ('model', ('vstd-model',))),
        root_role_decisions=(RootRoleDecision(kind='VERIFIER', status='APPLIES', reason="agent.py evaluate, under check == 'actions', refutes a declared action through the executable membership test `(text(action['tool']), action['record']) not in invocations` over the bound harness invocations, so the actions check is a native verifier."),),
    ),
    _spec(
        'vstd-architecture', 'ARCH', ('src/verifier/domains/contracts/arch_resolution.py', 'src/verifier/domains/contracts/arch_schedule.py', 'src/verifier/domains/contracts/arch_shapes.py'),
        'computational model architecture given as tensor shapes, operator definitions and static execution order',
        'The architecture contracts replay operator closure, static graph order and tensor shapes from retained declarations.',
        'Static declarations only; execution equivalence, operator truth, fusion and runtime behaviour are not established.',
        *('ACTUATOR', 'ASSET', 'CONTROLLER', 'FINBOT', 'LEDGER', 'MARKET', 'MEASUREMENT', 'POLICY', 'PROTOCOL', 'ROBOT', 'SENSOR', 'TRANSACTION'),
        operands=(),
        root_role_decisions=(RootRoleDecision(kind='VERIFIER', status='APPLIES', reason='arch_schedule.py _evaluate refutes a schedule that does not cover the retained graph nodes through `len(position) != len(nodes)`, so the execution-order replay is a native verifier.'),),
    ),
    _spec(
        'vstd-benchmark', 'BENCH', ('src/verifier/domains/bench.py', 'src/verifier/domains/contracts/bench_attempts.py', 'src/verifier/domains/contracts/bench_checks.py', 'src/verifier/domains/contracts/bench_checks_projection.py'),
        'benchmark specification graph with finite problem oracles and retained run observations',
        'The benchmark module and its contracts recompute oracle answers, scores, resource bounds and attempt policies.',
        'Finite oracle and retained-observation checks only; live measurement authenticity and oracle correctness beyond built-in predicates are excluded.',
        *('ACTUATOR', 'ASSET', 'CONTROLLER', 'FINBOT', 'LEDGER', 'MARKET', 'MEASUREMENT', 'POLICY', 'PROTOCOL', 'ROBOT', 'SENSOR', 'TRANSACTION'),
        operands=(('data', ('vstd-data',)), ('verifier', ('verifier-core-self',))),
        root_role_decisions=(RootRoleDecision(kind='VERIFIER', status='APPLIES', reason="bench.py evaluate, under check in ('oracles', 'coverage'), refutes a recomputed weighted score through the executable comparison `score < expected` against the declared minimum_score, so the oracle replay is the native verifier of the score."),),
    ),
    _spec(
        'vstd-bot', 'BOT', ('src/verifier/domains/bot.py', 'src/verifier/domains/contracts/bot_checks.py', 'src/verifier/domains/contracts/bot_inherited_ceiling.py'),
        'simulation-situated closed loop between one agent and one simulation',
        'The BOT module and its contracts bind an agent certificate and a simulation certificate; neither alone establishes the loop.',
        'Simulation-situated loop only; no real physical or financial effect is established. ROBOT, FINBOT, ACTUATOR and CONTROLLER are UNKNOWN: the simulation label exempts neither real physical nor financial consequence.',
        *('ACTUATOR', 'ASSET', 'CONTROLLER', 'FINBOT', 'LEDGER', 'MARKET', 'MEASUREMENT', 'POLICY', 'PROTOCOL', 'ROBOT', 'SENSOR', 'TRANSACTION'),
        operands=(('agent', ('vstd-agent',)), ('env', ('vstd-environment',)), ('sim', ('vstd-simulation',))),
        root_role_decisions=(RootRoleDecision(kind='VERIFIER', status='APPLIES', reason='bot.py containment refutes an invalid separation through `separation not in SEPARATIONS`, and bot.py loop refutes an observation or action the simulation projection does not reproduce through `observations[transition + 1]` and `actions[transition]`; both are native verifier checks.'),),
    ),
    _spec(
        'vstd-collective', 'COLLECTIVE', ('src/verifier/domains/collective.py', 'src/verifier/domains/contracts/collective_closure.py', 'src/verifier/domains/contracts/collective_constraints.py', 'src/verifier/domains/contracts/collective_lifecycle.py'),
        'fixed-membership collective assembled from ROLE components under declared decision classes',
        'The collective module and its contracts replay role graphs, membership lifecycle, quorum constraints and decision assembly.',
        'Declaration and assembly replay only; votes, occupancy, personhood, authority and participant failure or liveness are not established.',
        *('ACTUATOR', 'ASSET', 'CONTROLLER', 'FINBOT', 'LEDGER', 'MARKET', 'MEASUREMENT', 'POLICY', 'PROTOCOL', 'ROBOT', 'SENSOR', 'TRANSACTION'),
        operands=(('roles', ('vstd-role',)),),
        root_role_decisions=(RootRoleDecision(kind='VERIFIER', status='APPLIES', reason="collective.py _decisions, under check in ('decisions', 'quorum'), refutes a collective decision through `component_roles != required[decision_class]`, so the decision replay is a native verifier of the declared assembly policy."),),
    ),
    _spec(
        'vstd-human', 'HUMAN', ('src/verifier/domains/contracts/human_no_composition.py', 'src/verifier/domains/contracts/human_population_declaration.py', 'src/verifier/domains/contracts/human_template_irreversibility.py', 'src/verifier/domains/human.py'),
        'retained humanness assertion with declared evidence, lifecycle and enrollment population',
        'The human module and its contracts bind assertion metadata, evidence records, lifecycle events and population declarations.',
        'Assertion metadata and declared event order only; personhood, uniqueness, witness independence and physical liveness are NOT_ESTABLISHED.',
        *('ACTUATOR', 'ASSET', 'CONTROLLER', 'FINBOT', 'LEDGER', 'MARKET', 'MEASUREMENT', 'POLICY', 'PROTOCOL', 'ROBOT', 'SENSOR', 'TRANSACTION'),
        operands=(),
        root_role_decisions=(RootRoleDecision(kind='VERIFIER', status='APPLIES', reason="human.py _assertion refutes only the enumerated population denylist through the membership test `population.lower() in {'global', 'worldwide', 'all-humans', 'all humans'}` over four literal declarations; it establishes no population uniqueness beyond that denylist."),),
    ),
    _spec(
        'vstd-receipt', 'RECEIPT', (
            'src/verifier/domains/contracts/receipt_authenticity.py',
            'src/verifier/domains/contracts/receipt_chain.py',
            'src/verifier/domains/contracts/receipt_prerequisite_closure.py',
            'src/verifier/domains/contracts/receipt_statics.py',
            'src/verifier/domains/contracts/receipt_validation_replay.py',
        ),
        'The owner represents bounded checking of retained receipt bytes, declared prerequisite cones and finite chains, externally selected issuer-key statements, and selected independent-audit replay.',
        'The five files jointly cover receipt statics, prerequisite closure, chain continuity, authenticity statements and validation replay. They check supplied evidence rather than issue authoritative receipt history.',
        'No real-world issuer identity, trusted clock, revocation, challenge consumption, ledger registration, actual dependency, claim truth or whole-receipt conformance is established. Cryptography and core verification/parser/checker dependencies are outside the five-file ownership scope.',
        'POLICY', 'PROTOCOL',
        operands=(('hardware', ('vstd-hardware',)), ('subject', ('vstd-package-object',))),
    ),
    _spec(
        'vstd-role', 'ROLE', (
            'src/verifier/domains/contracts/role_closure.py',
            'src/verifier/domains/contracts/role_constraints.py',
            'src/verifier/domains/contracts/role_lifecycle.py',
            'src/verifier/domains/role.py',
        ),
        'The owner represents bounded checking of declared role classes, occupancy, constraints, lifecycle transitions and point-in-role decisions over supplied records.',
        'Four co-resident files jointly define the selected ROLE adapters and certificate replay boundary; separating the role adapter from its constraint, lifecycle and closure checks would omit declared owned behavior.',
        'No actual bearer, grant, HUMAN authenticity, real occurrence, enforcement, live occupancy or whole-tier conformance is established. Imported namespace, identity and verification engines remain outside the four owned files.',
        'POLICY', 'PROTOCOL',
    ),
    _reviewed_environment_spec(),
    _reviewed_graph_spec(),
    _reviewed_harness_spec(),
)

# Exact reviewed file and symbol surfaces; no path-only successor recognition.
REVIEWED_RETAINED_OWNER_SURFACES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ('vstd-event', (
        'file:src/verifier/domains/contracts/event_closure.py',
        'python:src/verifier/domains/contracts/event_closure.py:<module>',
        'python:src/verifier/domains/contracts/event_closure.py:EventClosureError',
        'python:src/verifier/domains/contracts/event_closure.py:registration',
        'python:src/verifier/domains/contracts/event_closure.py:EventClosureDescriptor',
        'python:src/verifier/domains/contracts/event_closure.py:_record',
        'python:src/verifier/domains/contracts/event_closure.py:_digest',
        'python:src/verifier/domains/contracts/event_closure.py:mechanism_digest',
        'python:src/verifier/domains/contracts/event_closure.py:_policy',
        'python:src/verifier/domains/contracts/event_closure.py:event_closure_policy',
        'python:src/verifier/domains/contracts/event_closure.py:_request',
        'python:src/verifier/domains/contracts/event_closure.py:event_closure_request',
        'python:src/verifier/domains/contracts/event_closure.py:_decode_b64',
        'python:src/verifier/domains/contracts/event_closure.py:_parameters',
        'python:src/verifier/domains/contracts/event_closure.py:_evaluate',
        'python:src/verifier/domains/contracts/event_closure.py:_EventClosureMechanism',
        'python:src/verifier/domains/contracts/event_closure.py:_EventClosureMechanism.__init__',
        'python:src/verifier/domains/contracts/event_closure.py:_EventClosureMechanism.evaluate',
        'python:src/verifier/domains/contracts/event_closure.py:_build',
        'python:src/verifier/domains/contracts/event_closure.py:build_event_closure_certificate',
        'python:src/verifier/domains/contracts/event_closure.py:recheck_event_closure_certificate',
        'file:src/verifier/domains/contracts/event_dispatch.py',
        'python:src/verifier/domains/contracts/event_dispatch.py:<module>',
        'python:src/verifier/domains/contracts/event_dispatch.py:EventDispatchError',
        'python:src/verifier/domains/contracts/event_dispatch.py:registration',
        'python:src/verifier/domains/contracts/event_dispatch.py:EventDispatchDescriptor',
        'python:src/verifier/domains/contracts/event_dispatch.py:_record',
        'python:src/verifier/domains/contracts/event_dispatch.py:_hash',
        'python:src/verifier/domains/contracts/event_dispatch.py:mechanism_digest',
        'python:src/verifier/domains/contracts/event_dispatch.py:_policy',
        'python:src/verifier/domains/contracts/event_dispatch.py:event_dispatch_policy',
        'python:src/verifier/domains/contracts/event_dispatch.py:_request',
        'python:src/verifier/domains/contracts/event_dispatch.py:event_dispatch_request',
        'python:src/verifier/domains/contracts/event_dispatch.py:_name',
        'python:src/verifier/domains/contracts/event_dispatch.py:_state',
        'python:src/verifier/domains/contracts/event_dispatch.py:_handlers',
        'python:src/verifier/domains/contracts/event_dispatch.py:_replay_log',
        'python:src/verifier/domains/contracts/event_dispatch.py:_evaluate',
        'python:src/verifier/domains/contracts/event_dispatch.py:_parameters',
        'python:src/verifier/domains/contracts/event_dispatch.py:_EventDispatchMechanism',
        'python:src/verifier/domains/contracts/event_dispatch.py:_EventDispatchMechanism.__init__',
        'python:src/verifier/domains/contracts/event_dispatch.py:_EventDispatchMechanism.evaluate',
        'python:src/verifier/domains/contracts/event_dispatch.py:_build',
        'python:src/verifier/domains/contracts/event_dispatch.py:build_event_dispatch_certificate',
        'python:src/verifier/domains/contracts/event_dispatch.py:recheck_event_dispatch_certificate',
        'file:src/verifier/domains/contracts/event_prerequisites.py',
        'python:src/verifier/domains/contracts/event_prerequisites.py:<module>',
        'python:src/verifier/domains/contracts/event_prerequisites.py:EventPrerequisitesError',
        'python:src/verifier/domains/contracts/event_prerequisites.py:registration',
        'python:src/verifier/domains/contracts/event_prerequisites.py:EventPrerequisitesDescriptor',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_record',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_hash',
        'python:src/verifier/domains/contracts/event_prerequisites.py:mechanism_digest',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_policy',
        'python:src/verifier/domains/contracts/event_prerequisites.py:event_prerequisites_policy',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_limits',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_request',
        'python:src/verifier/domains/contracts/event_prerequisites.py:event_prerequisites_request',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_integer',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_evaluate',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_parameters',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_EventPrerequisitesMechanism',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_EventPrerequisitesMechanism.__init__',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_EventPrerequisitesMechanism.evaluate',
        'python:src/verifier/domains/contracts/event_prerequisites.py:_build',
        'python:src/verifier/domains/contracts/event_prerequisites.py:build_event_prerequisites_certificate',
        'python:src/verifier/domains/contracts/event_prerequisites.py:recheck_event_prerequisites_certificate',
        'python-binding:src/verifier/domains/contracts/event_closure.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/event_closure.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/event_closure.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/event_closure.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/event_closure.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/event_closure.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/event_closure.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/event_closure.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/event_closure.py:LOG_VERSION',
        'python-export:src/verifier/domains/contracts/event_closure.py:LOG_VERSION',
        'python-binding:src/verifier/domains/contracts/event_closure.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/event_closure.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/event_closure.py:EventClosureDescriptor',
        'python-export:src/verifier/domains/contracts/event_closure.py:EventClosureError',
        'python-export:src/verifier/domains/contracts/event_closure.py:registration',
        'python-export:src/verifier/domains/contracts/event_closure.py:event_closure_policy',
        'python-export:src/verifier/domains/contracts/event_closure.py:event_closure_request',
        'python-export:src/verifier/domains/contracts/event_closure.py:build_event_closure_certificate',
        'python-export:src/verifier/domains/contracts/event_closure.py:recheck_event_closure_certificate',
        'python-binding:src/verifier/domains/contracts/event_dispatch.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/event_dispatch.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/event_dispatch.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/event_dispatch.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/event_dispatch.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:EventDispatchDescriptor',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:EventDispatchError',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:registration',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:event_dispatch_policy',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:event_dispatch_request',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:build_event_dispatch_certificate',
        'python-export:src/verifier/domains/contracts/event_dispatch.py:recheck_event_dispatch_certificate',
        'python-binding:src/verifier/domains/contracts/event_prerequisites.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/event_prerequisites.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/event_prerequisites.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/event_prerequisites.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/event_prerequisites.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:EventPrerequisitesDescriptor',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:EventPrerequisitesError',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:registration',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:event_prerequisites_policy',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:event_prerequisites_request',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:build_event_prerequisites_certificate',
        'python-export:src/verifier/domains/contracts/event_prerequisites.py:recheck_event_prerequisites_certificate',
    )),
    ('vstd-space', (
        'file:src/verifier/domains/contracts/space_closure.py',
        'python:src/verifier/domains/contracts/space_closure.py:<module>',
        'python:src/verifier/domains/contracts/space_closure.py:SpaceClosureError',
        'python:src/verifier/domains/contracts/space_closure.py:registration',
        'python:src/verifier/domains/contracts/space_closure.py:SpaceClosureDescriptor',
        'python:src/verifier/domains/contracts/space_closure.py:_record',
        'python:src/verifier/domains/contracts/space_closure.py:_digest',
        'python:src/verifier/domains/contracts/space_closure.py:mechanism_digest',
        'python:src/verifier/domains/contracts/space_closure.py:_policy',
        'python:src/verifier/domains/contracts/space_closure.py:space_closure_policy',
        'python:src/verifier/domains/contracts/space_closure.py:_request',
        'python:src/verifier/domains/contracts/space_closure.py:space_closure_request',
        'python:src/verifier/domains/contracts/space_closure.py:_decode_b64',
        'python:src/verifier/domains/contracts/space_closure.py:_parameters',
        'python:src/verifier/domains/contracts/space_closure.py:_evaluate',
        'python:src/verifier/domains/contracts/space_closure.py:_SpaceClosureMechanism',
        'python:src/verifier/domains/contracts/space_closure.py:_SpaceClosureMechanism.__init__',
        'python:src/verifier/domains/contracts/space_closure.py:_SpaceClosureMechanism.evaluate',
        'python:src/verifier/domains/contracts/space_closure.py:_build',
        'python:src/verifier/domains/contracts/space_closure.py:build_space_closure_certificate',
        'python:src/verifier/domains/contracts/space_closure.py:recheck_space_closure_certificate',
        'file:src/verifier/domains/contracts/space_layout.py',
        'python:src/verifier/domains/contracts/space_layout.py:<module>',
        'python:src/verifier/domains/contracts/space_layout.py:SpaceLayoutError',
        'python:src/verifier/domains/contracts/space_layout.py:registration',
        'python:src/verifier/domains/contracts/space_layout.py:SpaceLayoutDescriptor',
        'python:src/verifier/domains/contracts/space_layout.py:_record',
        'python:src/verifier/domains/contracts/space_layout.py:_hash',
        'python:src/verifier/domains/contracts/space_layout.py:mechanism_digest',
        'python:src/verifier/domains/contracts/space_layout.py:_policy',
        'python:src/verifier/domains/contracts/space_layout.py:space_layout_policy',
        'python:src/verifier/domains/contracts/space_layout.py:_limits',
        'python:src/verifier/domains/contracts/space_layout.py:_request',
        'python:src/verifier/domains/contracts/space_layout.py:space_layout_request',
        'python:src/verifier/domains/contracts/space_layout.py:_integer',
        'python:src/verifier/domains/contracts/space_layout.py:_evaluate',
        'python:src/verifier/domains/contracts/space_layout.py:_parameters',
        'python:src/verifier/domains/contracts/space_layout.py:_SpaceLayoutMechanism',
        'python:src/verifier/domains/contracts/space_layout.py:_SpaceLayoutMechanism.__init__',
        'python:src/verifier/domains/contracts/space_layout.py:_SpaceLayoutMechanism.evaluate',
        'python:src/verifier/domains/contracts/space_layout.py:_build',
        'python:src/verifier/domains/contracts/space_layout.py:build_space_layout_certificate',
        'python:src/verifier/domains/contracts/space_layout.py:recheck_space_layout_certificate',
        'file:src/verifier/domains/contracts/space_migration.py',
        'python:src/verifier/domains/contracts/space_migration.py:<module>',
        'python:src/verifier/domains/contracts/space_migration.py:SpaceMigrationError',
        'python:src/verifier/domains/contracts/space_migration.py:registration',
        'python:src/verifier/domains/contracts/space_migration.py:SpaceMigrationDescriptor',
        'python:src/verifier/domains/contracts/space_migration.py:_record',
        'python:src/verifier/domains/contracts/space_migration.py:_digest',
        'python:src/verifier/domains/contracts/space_migration.py:mechanism_digest',
        'python:src/verifier/domains/contracts/space_migration.py:_policy',
        'python:src/verifier/domains/contracts/space_migration.py:space_migration_policy',
        'python:src/verifier/domains/contracts/space_migration.py:_request',
        'python:src/verifier/domains/contracts/space_migration.py:space_migration_request',
        'python:src/verifier/domains/contracts/space_migration.py:_decode_b64',
        'python:src/verifier/domains/contracts/space_migration.py:_parameters',
        'python:src/verifier/domains/contracts/space_migration.py:_child',
        'python:src/verifier/domains/contracts/space_migration.py:_integer',
        'python:src/verifier/domains/contracts/space_migration.py:_evaluate',
        'python:src/verifier/domains/contracts/space_migration.py:_SpaceMigrationMechanism',
        'python:src/verifier/domains/contracts/space_migration.py:_SpaceMigrationMechanism.__init__',
        'python:src/verifier/domains/contracts/space_migration.py:_SpaceMigrationMechanism.evaluate',
        'python:src/verifier/domains/contracts/space_migration.py:_build',
        'python:src/verifier/domains/contracts/space_migration.py:build_space_migration_certificate',
        'python:src/verifier/domains/contracts/space_migration.py:recheck_space_migration_certificate',
        'python-binding:src/verifier/domains/contracts/space_closure.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/space_closure.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/space_closure.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/space_closure.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/space_closure.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/space_closure.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/space_closure.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/space_closure.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/space_closure.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/space_closure.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/space_closure.py:SpaceClosureDescriptor',
        'python-export:src/verifier/domains/contracts/space_closure.py:SpaceClosureError',
        'python-export:src/verifier/domains/contracts/space_closure.py:registration',
        'python-export:src/verifier/domains/contracts/space_closure.py:space_closure_policy',
        'python-export:src/verifier/domains/contracts/space_closure.py:space_closure_request',
        'python-export:src/verifier/domains/contracts/space_closure.py:build_space_closure_certificate',
        'python-export:src/verifier/domains/contracts/space_closure.py:recheck_space_closure_certificate',
        'python-binding:src/verifier/domains/contracts/space_layout.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/space_layout.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/space_layout.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/space_layout.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/space_layout.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/space_layout.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/space_layout.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/space_layout.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/space_layout.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/space_layout.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/space_layout.py:SpaceLayoutDescriptor',
        'python-export:src/verifier/domains/contracts/space_layout.py:SpaceLayoutError',
        'python-export:src/verifier/domains/contracts/space_layout.py:registration',
        'python-export:src/verifier/domains/contracts/space_layout.py:space_layout_policy',
        'python-export:src/verifier/domains/contracts/space_layout.py:space_layout_request',
        'python-export:src/verifier/domains/contracts/space_layout.py:build_space_layout_certificate',
        'python-export:src/verifier/domains/contracts/space_layout.py:recheck_space_layout_certificate',
        'python-binding:src/verifier/domains/contracts/space_migration.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/space_migration.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/space_migration.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/space_migration.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/space_migration.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/space_migration.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/space_migration.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/space_migration.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/space_migration.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/space_migration.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/space_migration.py:SpaceMigrationDescriptor',
        'python-export:src/verifier/domains/contracts/space_migration.py:SpaceMigrationError',
        'python-export:src/verifier/domains/contracts/space_migration.py:registration',
        'python-export:src/verifier/domains/contracts/space_migration.py:space_migration_policy',
        'python-export:src/verifier/domains/contracts/space_migration.py:space_migration_request',
        'python-export:src/verifier/domains/contracts/space_migration.py:build_space_migration_certificate',
        'python-export:src/verifier/domains/contracts/space_migration.py:recheck_space_migration_certificate',
    )),
    ('vstd-time', (
        'file:src/verifier/domains/contracts/time_closure.py',
        'python:src/verifier/domains/contracts/time_closure.py:<module>',
        'python:src/verifier/domains/contracts/time_closure.py:TimeClosureError',
        'python:src/verifier/domains/contracts/time_closure.py:TimeClosureUnavailable',
        'python:src/verifier/domains/contracts/time_closure.py:registration',
        'python:src/verifier/domains/contracts/time_closure.py:TimeClosureDescriptor',
        'python:src/verifier/domains/contracts/time_closure.py:_record',
        'python:src/verifier/domains/contracts/time_closure.py:_digest',
        'python:src/verifier/domains/contracts/time_closure.py:mechanism_digest',
        'python:src/verifier/domains/contracts/time_closure.py:_policy',
        'python:src/verifier/domains/contracts/time_closure.py:time_closure_policy',
        'python:src/verifier/domains/contracts/time_closure.py:_integer',
        'python:src/verifier/domains/contracts/time_closure.py:_text',
        'python:src/verifier/domains/contracts/time_closure.py:_request',
        'python:src/verifier/domains/contracts/time_closure.py:time_closure_request',
        'python:src/verifier/domains/contracts/time_closure.py:_decode_b64',
        'python:src/verifier/domains/contracts/time_closure.py:_parameters',
        'python:src/verifier/domains/contracts/time_closure.py:_preflight',
        'python:src/verifier/domains/contracts/time_closure.py:_inventory',
        'python:src/verifier/domains/contracts/time_closure.py:_child_subject',
        'python:src/verifier/domains/contracts/time_closure.py:_child',
        'python:src/verifier/domains/contracts/time_closure.py:_evaluate',
        'python:src/verifier/domains/contracts/time_closure.py:_TimeClosureMechanism',
        'python:src/verifier/domains/contracts/time_closure.py:_TimeClosureMechanism.__init__',
        'python:src/verifier/domains/contracts/time_closure.py:_TimeClosureMechanism.evaluate',
        'python:src/verifier/domains/contracts/time_closure.py:_build',
        'python:src/verifier/domains/contracts/time_closure.py:build_time_closure_certificate',
        'python:src/verifier/domains/contracts/time_closure.py:recheck_time_closure_certificate',
        'file:src/verifier/domains/contracts/time_order.py',
        'python:src/verifier/domains/contracts/time_order.py:<module>',
        'python:src/verifier/domains/contracts/time_order.py:TimeOrderError',
        'python:src/verifier/domains/contracts/time_order.py:TimeOrderUnavailable',
        'python:src/verifier/domains/contracts/time_order.py:registration',
        'python:src/verifier/domains/contracts/time_order.py:TimeOrderDescriptor',
        'python:src/verifier/domains/contracts/time_order.py:_record',
        'python:src/verifier/domains/contracts/time_order.py:_hash',
        'python:src/verifier/domains/contracts/time_order.py:mechanism_digest',
        'python:src/verifier/domains/contracts/time_order.py:_policy',
        'python:src/verifier/domains/contracts/time_order.py:time_order_policy',
        'python:src/verifier/domains/contracts/time_order.py:_limits',
        'python:src/verifier/domains/contracts/time_order.py:_request',
        'python:src/verifier/domains/contracts/time_order.py:time_order_request',
        'python:src/verifier/domains/contracts/time_order.py:_integer',
        'python:src/verifier/domains/contracts/time_order.py:_evaluate',
        'python:src/verifier/domains/contracts/time_order.py:_parameters',
        'python:src/verifier/domains/contracts/time_order.py:_TimeOrderMechanism',
        'python:src/verifier/domains/contracts/time_order.py:_TimeOrderMechanism.__init__',
        'python:src/verifier/domains/contracts/time_order.py:_TimeOrderMechanism.evaluate',
        'python:src/verifier/domains/contracts/time_order.py:_build',
        'python:src/verifier/domains/contracts/time_order.py:build_time_order_certificate',
        'python:src/verifier/domains/contracts/time_order.py:recheck_time_order_certificate',
        'file:src/verifier/domains/contracts/time_strict.py',
        'python:src/verifier/domains/contracts/time_strict.py:<module>',
        'python:src/verifier/domains/contracts/time_strict.py:TimeStrictError',
        'python:src/verifier/domains/contracts/time_strict.py:registration',
        'python:src/verifier/domains/contracts/time_strict.py:TimeStrictDescriptor',
        'python:src/verifier/domains/contracts/time_strict.py:_record',
        'python:src/verifier/domains/contracts/time_strict.py:_digest',
        'python:src/verifier/domains/contracts/time_strict.py:mechanism_digest',
        'python:src/verifier/domains/contracts/time_strict.py:_policy',
        'python:src/verifier/domains/contracts/time_strict.py:time_strict_policy',
        'python:src/verifier/domains/contracts/time_strict.py:_request',
        'python:src/verifier/domains/contracts/time_strict.py:time_strict_request',
        'python:src/verifier/domains/contracts/time_strict.py:_decode_b64',
        'python:src/verifier/domains/contracts/time_strict.py:_parameters',
        'python:src/verifier/domains/contracts/time_strict.py:_evaluate',
        'python:src/verifier/domains/contracts/time_strict.py:_TimeStrictMechanism',
        'python:src/verifier/domains/contracts/time_strict.py:_TimeStrictMechanism.__init__',
        'python:src/verifier/domains/contracts/time_strict.py:_TimeStrictMechanism.evaluate',
        'python:src/verifier/domains/contracts/time_strict.py:_build',
        'python:src/verifier/domains/contracts/time_strict.py:build_time_strict_certificate',
        'python:src/verifier/domains/contracts/time_strict.py:recheck_time_strict_certificate',
        'python-binding:src/verifier/domains/contracts/time_closure.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/time_closure.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/time_closure.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/time_closure.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/time_closure.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/time_closure.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/time_closure.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/time_closure.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/time_closure.py:INVENTORY_VERSION',
        'python-export:src/verifier/domains/contracts/time_closure.py:INVENTORY_VERSION',
        'python-binding:src/verifier/domains/contracts/time_closure.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/time_closure.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/time_closure.py:TimeClosureDescriptor',
        'python-export:src/verifier/domains/contracts/time_closure.py:TimeClosureError',
        'python-export:src/verifier/domains/contracts/time_closure.py:TimeClosureUnavailable',
        'python-export:src/verifier/domains/contracts/time_closure.py:registration',
        'python-export:src/verifier/domains/contracts/time_closure.py:time_closure_policy',
        'python-export:src/verifier/domains/contracts/time_closure.py:time_closure_request',
        'python-export:src/verifier/domains/contracts/time_closure.py:build_time_closure_certificate',
        'python-export:src/verifier/domains/contracts/time_closure.py:recheck_time_closure_certificate',
        'python-binding:src/verifier/domains/contracts/time_order.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/time_order.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/time_order.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/time_order.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/time_order.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/time_order.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/time_order.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/time_order.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/time_order.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/time_order.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/time_order.py:TimeOrderDescriptor',
        'python-export:src/verifier/domains/contracts/time_order.py:TimeOrderError',
        'python-export:src/verifier/domains/contracts/time_order.py:TimeOrderUnavailable',
        'python-export:src/verifier/domains/contracts/time_order.py:registration',
        'python-export:src/verifier/domains/contracts/time_order.py:time_order_policy',
        'python-export:src/verifier/domains/contracts/time_order.py:time_order_request',
        'python-export:src/verifier/domains/contracts/time_order.py:build_time_order_certificate',
        'python-export:src/verifier/domains/contracts/time_order.py:recheck_time_order_certificate',
        'python-binding:src/verifier/domains/contracts/time_strict.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/time_strict.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/time_strict.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/time_strict.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/time_strict.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/time_strict.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/time_strict.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/time_strict.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/time_strict.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/time_strict.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/time_strict.py:TimeStrictDescriptor',
        'python-export:src/verifier/domains/contracts/time_strict.py:TimeStrictError',
        'python-export:src/verifier/domains/contracts/time_strict.py:registration',
        'python-export:src/verifier/domains/contracts/time_strict.py:time_strict_policy',
        'python-export:src/verifier/domains/contracts/time_strict.py:time_strict_request',
        'python-export:src/verifier/domains/contracts/time_strict.py:build_time_strict_certificate',
        'python-export:src/verifier/domains/contracts/time_strict.py:recheck_time_strict_certificate',
    )),
    ('vstd-hypergraph', (
        'file:src/verifier/domains/contracts/hyper_closure.py',
        'python:src/verifier/domains/contracts/hyper_closure.py:<module>',
        'python:src/verifier/domains/contracts/hyper_closure.py:CurrentHyperClosureError',
        'python:src/verifier/domains/contracts/hyper_closure.py:_record',
        'python:src/verifier/domains/contracts/hyper_closure.py:_digest',
        'python:src/verifier/domains/contracts/hyper_closure.py:_name',
        'python:src/verifier/domains/contracts/hyper_closure.py:_limits',
        'python:src/verifier/domains/contracts/hyper_closure.py:mechanism_digest',
        'python:src/verifier/domains/contracts/hyper_closure.py:hyper_closure_policy',
        'python:src/verifier/domains/contracts/hyper_closure.py:_policy',
        'python:src/verifier/domains/contracts/hyper_closure.py:_request',
        'python:src/verifier/domains/contracts/hyper_closure.py:_capture_collection',
        'python:src/verifier/domains/contracts/hyper_closure.py:_parse_collection',
        'python:src/verifier/domains/contracts/hyper_closure.py:_cone',
        'python:src/verifier/domains/contracts/hyper_closure.py:hyper_closure_request',
        'python:src/verifier/domains/contracts/hyper_closure.py:_parameters',
        'python:src/verifier/domains/contracts/hyper_closure.py:_HyperClosureMechanism',
        'python:src/verifier/domains/contracts/hyper_closure.py:_HyperClosureMechanism.__init__',
        'python:src/verifier/domains/contracts/hyper_closure.py:_HyperClosureMechanism.evaluate',
        'python:src/verifier/domains/contracts/hyper_closure.py:_build',
        'python:src/verifier/domains/contracts/hyper_closure.py:build_hyper_closure_certificate',
        'python:src/verifier/domains/contracts/hyper_closure.py:recheck_hyper_closure_certificate',
        'file:src/verifier/domains/contracts/hyper_composed_ceiling.py',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:<module>',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:HyperComposedCeilingError',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:registration',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:HyperComposedCeilingDescriptor',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_record',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_digest',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:mechanism_digest',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_policy',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:hyper_composed_ceiling_policy',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_request',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:hyper_composed_ceiling_request',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_parameters',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_evaluate',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_Mechanism',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_Mechanism.__init__',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_Mechanism.evaluate',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:_build',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:build_hyper_composed_ceiling_certificate',
        'python:src/verifier/domains/contracts/hyper_composed_ceiling.py:recheck_hyper_composed_ceiling_certificate',
        'file:src/verifier/domains/contracts/hyper_unknown_absorption.py',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:<module>',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:HyperUnknownAbsorptionError',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:registration',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:HyperUnknownAbsorptionDescriptor',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_record',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_digest',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:dependency_paths',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:mechanism_digest',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_policy',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:hyper_unknown_absorption_policy',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:select_children',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_request',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:hyper_unknown_absorption_request',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_decode_b64',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_collection',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:bound_children',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:read_evidence',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_parameters',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_evaluate',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_Mechanism',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_Mechanism.__init__',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_Mechanism.evaluate',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:_build',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:build_hyper_unknown_absorption_certificate',
        'python:src/verifier/domains/contracts/hyper_unknown_absorption.py:recheck_hyper_unknown_absorption_certificate',
        'python-binding:src/verifier/domains/contracts/hyper_closure.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/hyper_closure.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/hyper_closure.py:PROPOSITION',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:PROPOSITION',
        'python-binding:src/verifier/domains/contracts/hyper_closure.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:CurrentHyperClosureError',
        'python-binding:src/verifier/domains/contracts/hyper_closure.py:DEFAULT_LIMITS',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:DEFAULT_LIMITS',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:mechanism_digest',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:hyper_closure_policy',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:hyper_closure_request',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:build_hyper_closure_certificate',
        'python-export:src/verifier/domains/contracts/hyper_closure.py:recheck_hyper_closure_certificate',
        'python-binding:src/verifier/domains/contracts/hyper_composed_ceiling.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/hyper_composed_ceiling.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/hyper_composed_ceiling.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/hyper_composed_ceiling.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/hyper_composed_ceiling.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:HyperComposedCeilingDescriptor',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:HyperComposedCeilingError',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:registration',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:hyper_composed_ceiling_policy',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:hyper_composed_ceiling_request',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:build_hyper_composed_ceiling_certificate',
        'python-export:src/verifier/domains/contracts/hyper_composed_ceiling.py:recheck_hyper_composed_ceiling_certificate',
        'python-binding:src/verifier/domains/contracts/hyper_unknown_absorption.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/hyper_unknown_absorption.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/hyper_unknown_absorption.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/hyper_unknown_absorption.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/hyper_unknown_absorption.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:HyperUnknownAbsorptionDescriptor',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:HyperUnknownAbsorptionError',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:registration',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:hyper_unknown_absorption_policy',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:hyper_unknown_absorption_request',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:build_hyper_unknown_absorption_certificate',
        'python-export:src/verifier/domains/contracts/hyper_unknown_absorption.py:recheck_hyper_unknown_absorption_certificate',
    )),
    ('vstd-owner', (
        'file:src/verifier/domains/contracts/owner_eligibility.py',
        'python:src/verifier/domains/contracts/owner_eligibility.py:<module>',
        'python:src/verifier/domains/contracts/owner_eligibility.py:OwnerEligibilityError',
        'python:src/verifier/domains/contracts/owner_eligibility.py:registration',
        'python:src/verifier/domains/contracts/owner_eligibility.py:OwnerEligibilityDescriptor',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_record',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_digest',
        'python:src/verifier/domains/contracts/owner_eligibility.py:mechanism_digest',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_policy',
        'python:src/verifier/domains/contracts/owner_eligibility.py:owner_eligibility_policy',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_isolation_binding',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_request',
        'python:src/verifier/domains/contracts/owner_eligibility.py:owner_eligibility_request',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_preflight',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_evaluate',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_parameters',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_OwnerEligibilityMechanism',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_OwnerEligibilityMechanism.__init__',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_OwnerEligibilityMechanism.evaluate',
        'python:src/verifier/domains/contracts/owner_eligibility.py:_build',
        'python:src/verifier/domains/contracts/owner_eligibility.py:build_owner_eligibility_certificate',
        'python:src/verifier/domains/contracts/owner_eligibility.py:recheck_owner_eligibility_certificate',
        'file:src/verifier/domains/contracts/owner_forks.py',
        'python:src/verifier/domains/contracts/owner_forks.py:<module>',
        'python:src/verifier/domains/contracts/owner_forks.py:OwnerForksError',
        'python:src/verifier/domains/contracts/owner_forks.py:registration',
        'python:src/verifier/domains/contracts/owner_forks.py:OwnerForksDescriptor',
        'python:src/verifier/domains/contracts/owner_forks.py:_record',
        'python:src/verifier/domains/contracts/owner_forks.py:_digest',
        'python:src/verifier/domains/contracts/owner_forks.py:mechanism_digest',
        'python:src/verifier/domains/contracts/owner_forks.py:_policy',
        'python:src/verifier/domains/contracts/owner_forks.py:owner_forks_policy',
        'python:src/verifier/domains/contracts/owner_forks.py:_request',
        'python:src/verifier/domains/contracts/owner_forks.py:owner_forks_request',
        'python:src/verifier/domains/contracts/owner_forks.py:_row',
        'python:src/verifier/domains/contracts/owner_forks.py:_label',
        'python:src/verifier/domains/contracts/owner_forks.py:_position',
        'python:src/verifier/domains/contracts/owner_forks.py:_decode_b64',
        'python:src/verifier/domains/contracts/owner_forks.py:_Scope',
        'python:src/verifier/domains/contracts/owner_forks.py:_Scope.__init__',
        'python:src/verifier/domains/contracts/owner_forks.py:_Scope.holder',
        'python:src/verifier/domains/contracts/owner_forks.py:_Scope.held_object',
        'python:src/verifier/domains/contracts/owner_forks.py:_holdings',
        'python:src/verifier/domains/contracts/owner_forks.py:_chain_findings',
        'python:src/verifier/domains/contracts/owner_forks.py:_forks',
        'python:src/verifier/domains/contracts/owner_forks.py:_detect',
        'python:src/verifier/domains/contracts/owner_forks.py:_evaluate',
        'python:src/verifier/domains/contracts/owner_forks.py:_parameters',
        'python:src/verifier/domains/contracts/owner_forks.py:_OwnerForksMechanism',
        'python:src/verifier/domains/contracts/owner_forks.py:_OwnerForksMechanism.__init__',
        'python:src/verifier/domains/contracts/owner_forks.py:_OwnerForksMechanism.evaluate',
        'python:src/verifier/domains/contracts/owner_forks.py:_build',
        'python:src/verifier/domains/contracts/owner_forks.py:build_owner_forks_certificate',
        'python:src/verifier/domains/contracts/owner_forks.py:recheck_owner_forks_certificate',
        'file:src/verifier/domains/contracts/owner_replay.py',
        'python:src/verifier/domains/contracts/owner_replay.py:<module>',
        'python:src/verifier/domains/contracts/owner_replay.py:OwnerReplayError',
        'python:src/verifier/domains/contracts/owner_replay.py:registration',
        'python:src/verifier/domains/contracts/owner_replay.py:OwnerReplayDescriptor',
        'python:src/verifier/domains/contracts/owner_replay.py:_record',
        'python:src/verifier/domains/contracts/owner_replay.py:_digest',
        'python:src/verifier/domains/contracts/owner_replay.py:mechanism_digest',
        'python:src/verifier/domains/contracts/owner_replay.py:_policy',
        'python:src/verifier/domains/contracts/owner_replay.py:owner_replay_policy',
        'python:src/verifier/domains/contracts/owner_replay.py:_request',
        'python:src/verifier/domains/contracts/owner_replay.py:owner_replay_request',
        'python:src/verifier/domains/contracts/owner_replay.py:_row',
        'python:src/verifier/domains/contracts/owner_replay.py:_label',
        'python:src/verifier/domains/contracts/owner_replay.py:_position',
        'python:src/verifier/domains/contracts/owner_replay.py:_term',
        'python:src/verifier/domains/contracts/owner_replay.py:_ended',
        'python:src/verifier/domains/contracts/owner_replay.py:_held',
        'python:src/verifier/domains/contracts/owner_replay.py:_decode_b64',
        'python:src/verifier/domains/contracts/owner_replay.py:_limbs',
        'python:src/verifier/domains/contracts/owner_replay.py:_Scope',
        'python:src/verifier/domains/contracts/owner_replay.py:_Scope.__init__',
        'python:src/verifier/domains/contracts/owner_replay.py:_Scope.holder',
        'python:src/verifier/domains/contracts/owner_replay.py:_Scope.held_object',
        'python:src/verifier/domains/contracts/owner_replay.py:_grant',
        'python:src/verifier/domains/contracts/owner_replay.py:_grants',
        'python:src/verifier/domains/contracts/owner_replay.py:_rows',
        'python:src/verifier/domains/contracts/owner_replay.py:_replay',
        'python:src/verifier/domains/contracts/owner_replay.py:_evaluate',
        'python:src/verifier/domains/contracts/owner_replay.py:_parameters',
        'python:src/verifier/domains/contracts/owner_replay.py:_OwnerReplayMechanism',
        'python:src/verifier/domains/contracts/owner_replay.py:_OwnerReplayMechanism.__init__',
        'python:src/verifier/domains/contracts/owner_replay.py:_OwnerReplayMechanism.evaluate',
        'python:src/verifier/domains/contracts/owner_replay.py:_build',
        'python:src/verifier/domains/contracts/owner_replay.py:build_owner_replay_certificate',
        'python:src/verifier/domains/contracts/owner_replay.py:recheck_owner_replay_certificate',
        'file:src/verifier/domains/owner.py',
        'python:src/verifier/domains/owner.py:<module>',
        'python:src/verifier/domains/owner.py:evaluate',
        'python-binding:src/verifier/domains/contracts/owner_eligibility.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/owner_eligibility.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/owner_eligibility.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/owner_eligibility.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/owner_eligibility.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:OwnerEligibilityDescriptor',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:OwnerEligibilityError',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:registration',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:owner_eligibility_policy',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:owner_eligibility_request',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:build_owner_eligibility_certificate',
        'python-export:src/verifier/domains/contracts/owner_eligibility.py:recheck_owner_eligibility_certificate',
        'python-binding:src/verifier/domains/contracts/owner_forks.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/owner_forks.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/owner_forks.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/owner_forks.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/owner_forks.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/owner_forks.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/owner_forks.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/owner_forks.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/owner_forks.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/owner_forks.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/owner_forks.py:OwnerForksDescriptor',
        'python-export:src/verifier/domains/contracts/owner_forks.py:OwnerForksError',
        'python-export:src/verifier/domains/contracts/owner_forks.py:registration',
        'python-export:src/verifier/domains/contracts/owner_forks.py:owner_forks_policy',
        'python-export:src/verifier/domains/contracts/owner_forks.py:owner_forks_request',
        'python-export:src/verifier/domains/contracts/owner_forks.py:build_owner_forks_certificate',
        'python-export:src/verifier/domains/contracts/owner_forks.py:recheck_owner_forks_certificate',
        'python-binding:src/verifier/domains/contracts/owner_replay.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/owner_replay.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/owner_replay.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/owner_replay.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/owner_replay.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/owner_replay.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/owner_replay.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/owner_replay.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/owner_replay.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/owner_replay.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/owner_replay.py:OwnerReplayDescriptor',
        'python-export:src/verifier/domains/contracts/owner_replay.py:OwnerReplayError',
        'python-export:src/verifier/domains/contracts/owner_replay.py:registration',
        'python-export:src/verifier/domains/contracts/owner_replay.py:owner_replay_policy',
        'python-export:src/verifier/domains/contracts/owner_replay.py:owner_replay_request',
        'python-export:src/verifier/domains/contracts/owner_replay.py:build_owner_replay_certificate',
        'python-export:src/verifier/domains/contracts/owner_replay.py:recheck_owner_replay_certificate',
    )),
    ('vstd-training', (
        'file:src/verifier/domains/contracts/train_accumulation.py',
        'python:src/verifier/domains/contracts/train_accumulation.py:<module>',
        'python:src/verifier/domains/contracts/train_accumulation.py:TrainAccumulationError',
        'python:src/verifier/domains/contracts/train_accumulation.py:registration',
        'python:src/verifier/domains/contracts/train_accumulation.py:TrainAccumulationDescriptor',
        'python:src/verifier/domains/contracts/train_accumulation.py:_record',
        'python:src/verifier/domains/contracts/train_accumulation.py:_hash',
        'python:src/verifier/domains/contracts/train_accumulation.py:mechanism_digest',
        'python:src/verifier/domains/contracts/train_accumulation.py:_policy',
        'python:src/verifier/domains/contracts/train_accumulation.py:train_accumulation_policy',
        'python:src/verifier/domains/contracts/train_accumulation.py:_request',
        'python:src/verifier/domains/contracts/train_accumulation.py:train_accumulation_request',
        'python:src/verifier/domains/contracts/train_accumulation.py:_host_adds_binary64',
        'python:src/verifier/domains/contracts/train_accumulation.py:_number',
        'python:src/verifier/domains/contracts/train_accumulation.py:_steps',
        'python:src/verifier/domains/contracts/train_accumulation.py:_reduce',
        'python:src/verifier/domains/contracts/train_accumulation.py:_tree',
        'python:src/verifier/domains/contracts/train_accumulation.py:_tree.leaf',
        'python:src/verifier/domains/contracts/train_accumulation.py:_reduction',
        'python:src/verifier/domains/contracts/train_accumulation.py:_evaluate',
        'python:src/verifier/domains/contracts/train_accumulation.py:_parameters',
        'python:src/verifier/domains/contracts/train_accumulation.py:_TrainAccumulationMechanism',
        'python:src/verifier/domains/contracts/train_accumulation.py:_TrainAccumulationMechanism.__init__',
        'python:src/verifier/domains/contracts/train_accumulation.py:_TrainAccumulationMechanism.evaluate',
        'python:src/verifier/domains/contracts/train_accumulation.py:_build',
        'python:src/verifier/domains/contracts/train_accumulation.py:build_train_accumulation_certificate',
        'python:src/verifier/domains/contracts/train_accumulation.py:recheck_train_accumulation_certificate',
        'file:src/verifier/domains/contracts/train_checks.py',
        'python:src/verifier/domains/contracts/train_checks.py:<module>',
        'python:src/verifier/domains/contracts/train_checks.py:_check',
        'python:src/verifier/domains/contracts/train_checks.py:scope',
        'python:src/verifier/domains/contracts/train_checks.py:registration',
        'python:src/verifier/domains/contracts/train_checks.py:proposition_digest',
        'python:src/verifier/domains/contracts/train_checks.py:TrainDescriptor',
        'python:src/verifier/domains/contracts/train_checks.py:TrainDescriptor.CERTIFICATE_VERSION',
        'python:src/verifier/domains/contracts/train_checks.py:TrainDescriptor.PROPOSITION_DIGEST',
        'python:src/verifier/domains/contracts/train_checks.py:TrainChecksError',
        'python:src/verifier/domains/contracts/train_checks.py:_record',
        'python:src/verifier/domains/contracts/train_checks.py:_hash',
        'python:src/verifier/domains/contracts/train_checks.py:_runtime_identity',
        'python:src/verifier/domains/contracts/train_checks.py:mechanism_digest',
        'python:src/verifier/domains/contracts/train_checks.py:_policy',
        'python:src/verifier/domains/contracts/train_checks.py:train_checks_policy',
        'python:src/verifier/domains/contracts/train_checks.py:_limits',
        'python:src/verifier/domains/contracts/train_checks.py:_request',
        'python:src/verifier/domains/contracts/train_checks.py:train_checks_request',
        'python:src/verifier/domains/contracts/train_checks.py:_evaluate',
        'python:src/verifier/domains/contracts/train_checks.py:_parameters',
        'python:src/verifier/domains/contracts/train_checks.py:_TrainChecksMechanism',
        'python:src/verifier/domains/contracts/train_checks.py:_TrainChecksMechanism.__init__',
        'python:src/verifier/domains/contracts/train_checks.py:_TrainChecksMechanism.evaluate',
        'python:src/verifier/domains/contracts/train_checks.py:_build',
        'python:src/verifier/domains/contracts/train_checks.py:build_train_checks_certificate',
        'python:src/verifier/domains/contracts/train_checks.py:recheck_train_checks_certificate',
        'file:src/verifier/domains/contracts/train_data_bridge.py',
        'python:src/verifier/domains/contracts/train_data_bridge.py:<module>',
        'python:src/verifier/domains/contracts/train_data_bridge.py:TrainDataBridgeError',
        'python:src/verifier/domains/contracts/train_data_bridge.py:registration',
        'python:src/verifier/domains/contracts/train_data_bridge.py:TrainDataBridgeDescriptor',
        'python:src/verifier/domains/contracts/train_data_bridge.py:mechanism_digest',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_policy',
        'python:src/verifier/domains/contracts/train_data_bridge.py:train_data_bridge_policy',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_child_selection',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_request',
        'python:src/verifier/domains/contracts/train_data_bridge.py:train_data_bridge_request',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_parameters',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_child_bytes',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_child_evidence',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_evaluate',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_BridgeMechanism',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_BridgeMechanism.__init__',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_BridgeMechanism.evaluate',
        'python:src/verifier/domains/contracts/train_data_bridge.py:_build',
        'python:src/verifier/domains/contracts/train_data_bridge.py:build_train_data_bridge_certificate',
        'python:src/verifier/domains/contracts/train_data_bridge.py:recheck_train_data_bridge_certificate',
        'file:src/verifier/domains/train.py',
        'python:src/verifier/domains/train.py:<module>',
        'python:src/verifier/domains/train.py:evaluate',
        'python-binding:src/verifier/domains/contracts/train_accumulation.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/train_accumulation.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/train_accumulation.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/train_accumulation.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/train_accumulation.py:OPERATION',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:OPERATION',
        'python-binding:src/verifier/domains/contracts/train_accumulation.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:PROPOSITION_DIGEST',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:TrainAccumulationDescriptor',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:TrainAccumulationError',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:registration',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:train_accumulation_policy',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:train_accumulation_request',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:build_train_accumulation_certificate',
        'python-export:src/verifier/domains/contracts/train_accumulation.py:recheck_train_accumulation_certificate',
        'python-binding:src/verifier/domains/contracts/train_checks.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/train_checks.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/train_checks.py:CHECKS',
        'python-export:src/verifier/domains/contracts/train_checks.py:CHECKS',
        'python-binding:src/verifier/domains/contracts/train_checks.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/train_checks.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/train_checks.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/train_checks.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/train_checks.py:registration',
        'python-export:src/verifier/domains/contracts/train_checks.py:scope',
        'python-export:src/verifier/domains/contracts/train_checks.py:TrainDescriptor',
        'python-export:src/verifier/domains/contracts/train_checks.py:TrainChecksError',
        'python-export:src/verifier/domains/contracts/train_checks.py:train_checks_policy',
        'python-export:src/verifier/domains/contracts/train_checks.py:train_checks_request',
        'python-export:src/verifier/domains/contracts/train_checks.py:build_train_checks_certificate',
        'python-export:src/verifier/domains/contracts/train_checks.py:recheck_train_checks_certificate',
        'python-binding:src/verifier/domains/contracts/train_data_bridge.py:SEMANTIC_VERSION',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:SEMANTIC_VERSION',
        'python-binding:src/verifier/domains/contracts/train_data_bridge.py:COORDINATE',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:COORDINATE',
        'python-binding:src/verifier/domains/contracts/train_data_bridge.py:CERTIFICATE_VERSION',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:CERTIFICATE_VERSION',
        'python-binding:src/verifier/domains/contracts/train_data_bridge.py:EVIDENCE_VERSION',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:EVIDENCE_VERSION',
        'python-binding:src/verifier/domains/contracts/train_data_bridge.py:SCOPE',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:SCOPE',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:TrainDataBridgeDescriptor',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:TrainDataBridgeError',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:registration',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:train_data_bridge_policy',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:train_data_bridge_request',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:build_train_data_bridge_certificate',
        'python-export:src/verifier/domains/contracts/train_data_bridge.py:recheck_train_data_bridge_certificate',
    )),
    ('vstd-identity',
     ('file:src/verifier/domains/contracts/identity_lifecycle.py',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:<module>',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:IdentityLifecycleError',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:IdentityLifecycleUnavailable',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_capture',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_capture.visit',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_retained_preflight',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_record',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:registration',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_hash',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_text',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_time',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:mechanism_digest',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_policy',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:identity_lifecycle_policy',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_request',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:identity_lifecycle_request',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_evaluate',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_parameters',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_IdentityLifecycleMechanism',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_IdentityLifecycleMechanism.__init__',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_IdentityLifecycleMechanism.evaluate',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_binding',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_retained_claims',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:_build',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:build_identity_lifecycle_certificate',
      'python:src/verifier/domains/contracts/identity_lifecycle.py:recheck_identity_lifecycle_certificate',
      'file:src/verifier/domains/contracts/identity_lifecycle_replay.py',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:<module>',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:_digest',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:_time',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:_text',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:_hex',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:_ref',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:_Stop',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:_Stop.__init__',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:_plain_fence',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:replay_declared_identity_lifecycle',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:replay_declared_identity_lifecycle.take',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:replay_declared_identity_lifecycle.require',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:replay_declared_identity_lifecycle.violation',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:replay_declared_identity_lifecycle.inspect',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:replay_declared_identity_lifecycle.binding_grammar',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:replay_declared_identity_lifecycle.event_grammar',
      'python:src/verifier/domains/contracts/identity_lifecycle_replay.py:replay_declared_identity_lifecycle.row_grammar',
      'file:src/verifier/domains/contracts/identity_occupancy.py',
      'python:src/verifier/domains/contracts/identity_occupancy.py:<module>',
      'python:src/verifier/domains/contracts/identity_occupancy.py:_selected_id',
      'python:src/verifier/domains/contracts/identity_occupancy.py:_leaves',
      'python:src/verifier/domains/contracts/identity_occupancy.py:assess_identity_occupancy',
      'python:src/verifier/domains/contracts/identity_occupancy.py:assess_identity_occupancy.result',
      'python:src/verifier/domains/contracts/identity_occupancy.py:recheck_identity_occupancy',
      'file:src/verifier/domains/contracts/identity_presentation.py',
      'python:src/verifier/domains/contracts/identity_presentation.py:<module>',
      'python:src/verifier/domains/contracts/identity_presentation.py:IdentityPresentationError',
      'python:src/verifier/domains/contracts/identity_presentation.py:IdentityPresentationUnavailable',
      'python:src/verifier/domains/contracts/identity_presentation.py:_digest',
      'python:src/verifier/domains/contracts/identity_presentation.py:_capture',
      'python:src/verifier/domains/contracts/identity_presentation.py:_capture.visit',
      'python:src/verifier/domains/contracts/identity_presentation.py:_record',
      'python:src/verifier/domains/contracts/identity_presentation.py:registration',
      'python:src/verifier/domains/contracts/identity_presentation.py:_retained_preflight',
      'python:src/verifier/domains/contracts/identity_presentation.py:_hash',
      'python:src/verifier/domains/contracts/identity_presentation.py:_text',
      'python:src/verifier/domains/contracts/identity_presentation.py:_time',
      'python:src/verifier/domains/contracts/identity_presentation.py:_public_key',
      'python:src/verifier/domains/contracts/identity_presentation.py:mechanism_digest',
      'python:src/verifier/domains/contracts/identity_presentation.py:_policy',
      'python:src/verifier/domains/contracts/identity_presentation.py:identity_presentation_policy',
      'python:src/verifier/domains/contracts/identity_presentation.py:_admit_policy',
      'python:src/verifier/domains/contracts/identity_presentation.py:_admit_child_request',
      'python:src/verifier/domains/contracts/identity_presentation.py:_request',
      'python:src/verifier/domains/contracts/identity_presentation.py:identity_presentation_request',
      'python:src/verifier/domains/contracts/identity_presentation.py:claim_selection_digest',
      'python:src/verifier/domains/contracts/identity_presentation.py:support_signing_bytes',
      'python:src/verifier/domains/contracts/identity_presentation.py:probe_signing_bytes',
      'python:src/verifier/domains/contracts/identity_presentation.py:_verify_signature',
      'python:src/verifier/domains/contracts/identity_presentation.py:_lifecycle_evidence',
      'python:src/verifier/domains/contracts/identity_presentation.py:_support',
      'python:src/verifier/domains/contracts/identity_presentation.py:_exit_probe',
      'python:src/verifier/domains/contracts/identity_presentation.py:_declared_replay',
      'python:src/verifier/domains/contracts/identity_presentation.py:_retained_context',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate.take',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate.unavailable',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate.component',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate.inspect',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate.signature',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate.holder_signature',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate.child',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate.eligible',
      'python:src/verifier/domains/contracts/identity_presentation.py:_evaluate.terminal',
      'python:src/verifier/domains/contracts/identity_presentation.py:_parameters',
      'python:src/verifier/domains/contracts/identity_presentation.py:_IdentityPresentationMechanism',
      'python:src/verifier/domains/contracts/identity_presentation.py:_IdentityPresentationMechanism.__init__',
      'python:src/verifier/domains/contracts/identity_presentation.py:_IdentityPresentationMechanism.evaluate',
      'python:src/verifier/domains/contracts/identity_presentation.py:_binding',
      'python:src/verifier/domains/contracts/identity_presentation.py:_retained_claims',
      'python:src/verifier/domains/contracts/identity_presentation.py:_build',
      'python:src/verifier/domains/contracts/identity_presentation.py:_selection',
      'python:src/verifier/domains/contracts/identity_presentation.py:build_identity_presentation_certificate',
      'python:src/verifier/domains/contracts/identity_presentation.py:recheck_identity_presentation_certificate',
      'file:src/verifier/domains/contracts/identity_scope.py',
      'python:src/verifier/domains/contracts/identity_scope.py:<module>',
      'python:src/verifier/domains/contracts/identity_scope.py:IdentityScopeError',
      'python:src/verifier/domains/contracts/identity_scope.py:IdentityScopeUnavailable',
      'python:src/verifier/domains/contracts/identity_scope.py:_record',
      'python:src/verifier/domains/contracts/identity_scope.py:_hash',
      'python:src/verifier/domains/contracts/identity_scope.py:mechanism_digest',
      'python:src/verifier/domains/contracts/identity_scope.py:_policy',
      'python:src/verifier/domains/contracts/identity_scope.py:identity_scope_policy',
      'python:src/verifier/domains/contracts/identity_scope.py:_limits',
      'python:src/verifier/domains/contracts/identity_scope.py:_request',
      'python:src/verifier/domains/contracts/identity_scope.py:identity_scope_request',
      'python:src/verifier/domains/contracts/identity_scope.py:_evaluate',
      'python:src/verifier/domains/contracts/identity_scope.py:_parameters',
      'python:src/verifier/domains/contracts/identity_scope.py:_IdentityScopeMechanism',
      'python:src/verifier/domains/contracts/identity_scope.py:_IdentityScopeMechanism.__init__',
      'python:src/verifier/domains/contracts/identity_scope.py:_IdentityScopeMechanism.evaluate',
      'python:src/verifier/domains/contracts/identity_scope.py:_build',
      'python:src/verifier/domains/contracts/identity_scope.py:build_identity_scope_certificate',
      'python:src/verifier/domains/contracts/identity_scope.py:_carried_selection_boundary',
      'python:src/verifier/domains/contracts/identity_scope.py:recheck_identity_scope_certificate',
      'file:src/verifier/domains/identity.py',
      'python:src/verifier/domains/identity.py:<module>',
      'python:src/verifier/domains/identity.py:_occupancy',
      'python:src/verifier/domains/identity.py:evaluate',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:PROPOSITION',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:PROPOSITION',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:SCOPE',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:SCOPE',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:REQUEST_VERSION',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:REQUEST_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:POLICY_VERSION',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:POLICY_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:IdentityLifecycleError',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:IdentityLifecycleUnavailable',
      'python-binding:src/verifier/domains/contracts/identity_lifecycle.py:ROUTE_DESCRIPTOR',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:ROUTE_DESCRIPTOR',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:registration',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:identity_lifecycle_policy',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:identity_lifecycle_request',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:build_identity_lifecycle_certificate',
      'python-export:src/verifier/domains/contracts/identity_lifecycle.py:recheck_identity_lifecycle_certificate',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:SCOPE',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:SCOPE',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:PROPOSITION',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:PROPOSITION',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:REQUEST_VERSION',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:REQUEST_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:POLICY_VERSION',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:POLICY_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:IdentityPresentationError',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:IdentityPresentationUnavailable',
      'python-binding:src/verifier/domains/contracts/identity_presentation.py:ROUTE_DESCRIPTOR',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:ROUTE_DESCRIPTOR',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:registration',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:identity_presentation_policy',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:identity_presentation_request',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:claim_selection_digest',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:support_signing_bytes',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:probe_signing_bytes',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:build_identity_presentation_certificate',
      'python-export:src/verifier/domains/contracts/identity_presentation.py:recheck_identity_presentation_certificate',
      'python-binding:src/verifier/domains/contracts/identity_scope.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/identity_scope.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_scope.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/identity_scope.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/identity_scope.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/identity_scope.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_scope.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/identity_scope.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/identity_scope.py:SCOPE',
      'python-export:src/verifier/domains/contracts/identity_scope.py:SCOPE',
      'python-binding:src/verifier/domains/contracts/identity_scope.py:PROPOSITION',
      'python-export:src/verifier/domains/contracts/identity_scope.py:PROPOSITION',
      'python-binding:src/verifier/domains/contracts/identity_scope.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/identity_scope.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/identity_scope.py:IdentityScopeError',
      'python-export:src/verifier/domains/contracts/identity_scope.py:IdentityScopeUnavailable',
      'python-export:src/verifier/domains/contracts/identity_scope.py:identity_scope_policy',
      'python-export:src/verifier/domains/contracts/identity_scope.py:identity_scope_request',
      'python-export:src/verifier/domains/contracts/identity_scope.py:build_identity_scope_certificate',
      'python-export:src/verifier/domains/contracts/identity_scope.py:recheck_identity_scope_certificate')),
    ('vstd-actor',
     ('file:src/verifier/domains/actor.py',
      'python:src/verifier/domains/actor.py:<module>',
      'python:src/verifier/domains/actor.py:evaluate',
      'file:src/verifier/domains/contracts/actor_closure.py',
      'python:src/verifier/domains/contracts/actor_closure.py:<module>',
      'python:src/verifier/domains/contracts/actor_closure.py:ActorClosureError',
      'python:src/verifier/domains/contracts/actor_closure.py:registration',
      'python:src/verifier/domains/contracts/actor_closure.py:ActorClosureDescriptor',
      'python:src/verifier/domains/contracts/actor_closure.py:_record',
      'python:src/verifier/domains/contracts/actor_closure.py:_hash',
      'python:src/verifier/domains/contracts/actor_closure.py:mechanism_digest',
      'python:src/verifier/domains/contracts/actor_closure.py:_policy',
      'python:src/verifier/domains/contracts/actor_closure.py:actor_closure_policy',
      'python:src/verifier/domains/contracts/actor_closure.py:_limits',
      'python:src/verifier/domains/contracts/actor_closure.py:_request',
      'python:src/verifier/domains/contracts/actor_closure.py:actor_closure_request',
      'python:src/verifier/domains/contracts/actor_closure.py:_text',
      'python:src/verifier/domains/contracts/actor_closure.py:_position',
      'python:src/verifier/domains/contracts/actor_closure.py:_names',
      'python:src/verifier/domains/contracts/actor_closure.py:_typed',
      'python:src/verifier/domains/contracts/actor_closure.py:_Component',
      'python:src/verifier/domains/contracts/actor_closure.py:_Component.__init__',
      'python:src/verifier/domains/contracts/actor_closure.py:_Component.mark',
      'python:src/verifier/domains/contracts/actor_closure.py:_Component.to_dict',
      'python:src/verifier/domains/contracts/actor_closure.py:_parse_inventory',
      'python:src/verifier/domains/contracts/actor_closure.py:_parse_attributions',
      'python:src/verifier/domains/contracts/actor_closure.py:_closure',
      'python:src/verifier/domains/contracts/actor_closure.py:_evaluate',
      'python:src/verifier/domains/contracts/actor_closure.py:_parameters',
      'python:src/verifier/domains/contracts/actor_closure.py:_ActorClosureMechanism',
      'python:src/verifier/domains/contracts/actor_closure.py:_ActorClosureMechanism.__init__',
      'python:src/verifier/domains/contracts/actor_closure.py:_ActorClosureMechanism.evaluate',
      'python:src/verifier/domains/contracts/actor_closure.py:_build',
      'python:src/verifier/domains/contracts/actor_closure.py:build_actor_closure_certificate',
      'python:src/verifier/domains/contracts/actor_closure.py:recheck_actor_closure_certificate',
      'file:src/verifier/domains/contracts/actor_decision_record.py',
      'python:src/verifier/domains/contracts/actor_decision_record.py:<module>',
      'python:src/verifier/domains/contracts/actor_decision_record.py:ActorDecisionRecordError',
      'python:src/verifier/domains/contracts/actor_decision_record.py:registration',
      'python:src/verifier/domains/contracts/actor_decision_record.py:ActorDecisionRecordDescriptor',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_record',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_hash',
      'python:src/verifier/domains/contracts/actor_decision_record.py:mechanism_digest',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_policy',
      'python:src/verifier/domains/contracts/actor_decision_record.py:actor_decision_record_policy',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_limits',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_request',
      'python:src/verifier/domains/contracts/actor_decision_record.py:actor_decision_record_request',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_text',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_position',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_commitment',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_typed',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_decisions',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_retention',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_evaluate',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_parameters',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_ActorDecisionRecordMechanism',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_ActorDecisionRecordMechanism.__init__',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_ActorDecisionRecordMechanism.evaluate',
      'python:src/verifier/domains/contracts/actor_decision_record.py:_build',
      'python:src/verifier/domains/contracts/actor_decision_record.py:build_actor_decision_record_certificate',
      'python:src/verifier/domains/contracts/actor_decision_record.py:recheck_actor_decision_record_certificate',
      'file:src/verifier/domains/contracts/actor_replay.py',
      'python:src/verifier/domains/contracts/actor_replay.py:<module>',
      'python:src/verifier/domains/contracts/actor_replay.py:ActorReplayError',
      'python:src/verifier/domains/contracts/actor_replay.py:registration',
      'python:src/verifier/domains/contracts/actor_replay.py:ActorReplayDescriptor',
      'python:src/verifier/domains/contracts/actor_replay.py:_record',
      'python:src/verifier/domains/contracts/actor_replay.py:_hash',
      'python:src/verifier/domains/contracts/actor_replay.py:mechanism_digest',
      'python:src/verifier/domains/contracts/actor_replay.py:_policy',
      'python:src/verifier/domains/contracts/actor_replay.py:actor_replay_policy',
      'python:src/verifier/domains/contracts/actor_replay.py:_limits',
      'python:src/verifier/domains/contracts/actor_replay.py:_request',
      'python:src/verifier/domains/contracts/actor_replay.py:actor_replay_request',
      'python:src/verifier/domains/contracts/actor_replay.py:_text',
      'python:src/verifier/domains/contracts/actor_replay.py:_position',
      'python:src/verifier/domains/contracts/actor_replay.py:_sorted_unique',
      'python:src/verifier/domains/contracts/actor_replay.py:_classes',
      'python:src/verifier/domains/contracts/actor_replay.py:_keys',
      'python:src/verifier/domains/contracts/actor_replay.py:_keys.commitment',
      'python:src/verifier/domains/contracts/actor_replay.py:_typed',
      'python:src/verifier/domains/contracts/actor_replay.py:_replay',
      'python:src/verifier/domains/contracts/actor_replay.py:_evaluate',
      'python:src/verifier/domains/contracts/actor_replay.py:_parameters',
      'python:src/verifier/domains/contracts/actor_replay.py:_ActorReplayMechanism',
      'python:src/verifier/domains/contracts/actor_replay.py:_ActorReplayMechanism.__init__',
      'python:src/verifier/domains/contracts/actor_replay.py:_ActorReplayMechanism.evaluate',
      'python:src/verifier/domains/contracts/actor_replay.py:_build',
      'python:src/verifier/domains/contracts/actor_replay.py:build_actor_replay_certificate',
      'python:src/verifier/domains/contracts/actor_replay.py:recheck_actor_replay_certificate',
      'python-binding:src/verifier/domains/contracts/actor_closure.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/actor_closure.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/actor_closure.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/actor_closure.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/actor_closure.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/actor_closure.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/actor_closure.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/actor_closure.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/actor_closure.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/actor_closure.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/actor_closure.py:OBLIGATION_ROW',
      'python-export:src/verifier/domains/contracts/actor_closure.py:OBLIGATION_ROW',
      'python-binding:src/verifier/domains/contracts/actor_closure.py:SCOPE',
      'python-export:src/verifier/domains/contracts/actor_closure.py:SCOPE',
      'python-binding:src/verifier/domains/contracts/actor_closure.py:COMPONENTS',
      'python-export:src/verifier/domains/contracts/actor_closure.py:COMPONENTS',
      'python-export:src/verifier/domains/contracts/actor_closure.py:ActorClosureDescriptor',
      'python-export:src/verifier/domains/contracts/actor_closure.py:ActorClosureError',
      'python-export:src/verifier/domains/contracts/actor_closure.py:registration',
      'python-export:src/verifier/domains/contracts/actor_closure.py:actor_closure_policy',
      'python-export:src/verifier/domains/contracts/actor_closure.py:actor_closure_request',
      'python-export:src/verifier/domains/contracts/actor_closure.py:build_actor_closure_certificate',
      'python-export:src/verifier/domains/contracts/actor_closure.py:recheck_actor_closure_certificate',
      'python-binding:src/verifier/domains/contracts/actor_decision_record.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/actor_decision_record.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/actor_decision_record.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/actor_decision_record.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/actor_decision_record.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/actor_decision_record.py:OBLIGATION_ROW',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:OBLIGATION_ROW',
      'python-binding:src/verifier/domains/contracts/actor_decision_record.py:SCOPE',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:SCOPE',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:ActorDecisionRecordDescriptor',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:ActorDecisionRecordError',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:registration',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:actor_decision_record_policy',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:actor_decision_record_request',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:build_actor_decision_record_certificate',
      'python-export:src/verifier/domains/contracts/actor_decision_record.py:recheck_actor_decision_record_certificate',
      'python-binding:src/verifier/domains/contracts/actor_replay.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/actor_replay.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/actor_replay.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/actor_replay.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/actor_replay.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/actor_replay.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/actor_replay.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/actor_replay.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/actor_replay.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/actor_replay.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/actor_replay.py:OBLIGATION_ROW',
      'python-export:src/verifier/domains/contracts/actor_replay.py:OBLIGATION_ROW',
      'python-binding:src/verifier/domains/contracts/actor_replay.py:SCOPE',
      'python-export:src/verifier/domains/contracts/actor_replay.py:SCOPE',
      'python-export:src/verifier/domains/contracts/actor_replay.py:ActorReplayDescriptor',
      'python-export:src/verifier/domains/contracts/actor_replay.py:ActorReplayError',
      'python-export:src/verifier/domains/contracts/actor_replay.py:registration',
      'python-export:src/verifier/domains/contracts/actor_replay.py:actor_replay_policy',
      'python-export:src/verifier/domains/contracts/actor_replay.py:actor_replay_request',
      'python-export:src/verifier/domains/contracts/actor_replay.py:build_actor_replay_certificate',
      'python-export:src/verifier/domains/contracts/actor_replay.py:recheck_actor_replay_certificate')),
    ('vstd-agent',
     ('file:src/verifier/domains/agent.py',
      'python:src/verifier/domains/agent.py:<module>',
      'python:src/verifier/domains/agent.py:ceiling',
      'python:src/verifier/domains/agent.py:witnessed',
      'python:src/verifier/domains/agent.py:evaluate',
      'file:src/verifier/domains/contracts/agent_ceiling_fixity.py',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:<module>',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:AgentCeilingFixityError',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:registration',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:AgentCeilingFixityDescriptor',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_record',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_hash',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:mechanism_digest',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_policy',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:agent_ceiling_fixity_policy',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_limits',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_request',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:agent_ceiling_fixity_request',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_evaluate',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_parameters',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_AgentCeilingFixityMechanism',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_AgentCeilingFixityMechanism.__init__',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_AgentCeilingFixityMechanism.evaluate',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:_build',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:build_agent_ceiling_fixity_certificate',
      'python:src/verifier/domains/contracts/agent_ceiling_fixity.py:recheck_agent_ceiling_fixity_certificate',
      'file:src/verifier/domains/contracts/agent_checks.py',
      'python:src/verifier/domains/contracts/agent_checks.py:<module>',
      'python:src/verifier/domains/contracts/agent_checks.py:_check',
      'python:src/verifier/domains/contracts/agent_checks.py:scope',
      'python:src/verifier/domains/contracts/agent_checks.py:registration',
      'python:src/verifier/domains/contracts/agent_checks.py:proposition_digest',
      'python:src/verifier/domains/contracts/agent_checks.py:AgentDescriptor',
      'python:src/verifier/domains/contracts/agent_checks.py:AgentDescriptor.CERTIFICATE_VERSION',
      'python:src/verifier/domains/contracts/agent_checks.py:AgentDescriptor.PROPOSITION_DIGEST',
      'python:src/verifier/domains/contracts/agent_checks.py:AgentChecksError',
      'python:src/verifier/domains/contracts/agent_checks.py:_record',
      'python:src/verifier/domains/contracts/agent_checks.py:_hash',
      'python:src/verifier/domains/contracts/agent_checks.py:mechanism_digest',
      'python:src/verifier/domains/contracts/agent_checks.py:_policy',
      'python:src/verifier/domains/contracts/agent_checks.py:agent_checks_policy',
      'python:src/verifier/domains/contracts/agent_checks.py:_limits',
      'python:src/verifier/domains/contracts/agent_checks.py:_request',
      'python:src/verifier/domains/contracts/agent_checks.py:agent_checks_request',
      'python:src/verifier/domains/contracts/agent_checks.py:_evaluate',
      'python:src/verifier/domains/contracts/agent_checks.py:_parameters',
      'python:src/verifier/domains/contracts/agent_checks.py:_AgentChecksMechanism',
      'python:src/verifier/domains/contracts/agent_checks.py:_AgentChecksMechanism.__init__',
      'python:src/verifier/domains/contracts/agent_checks.py:_AgentChecksMechanism.evaluate',
      'python:src/verifier/domains/contracts/agent_checks.py:_build',
      'python:src/verifier/domains/contracts/agent_checks.py:build_agent_checks_certificate',
      'python:src/verifier/domains/contracts/agent_checks.py:recheck_agent_checks_certificate',
      'python-binding:src/verifier/domains/contracts/agent_ceiling_fixity.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/agent_ceiling_fixity.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/agent_ceiling_fixity.py:REQUEST_VERSION',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:REQUEST_VERSION',
      'python-binding:src/verifier/domains/contracts/agent_ceiling_fixity.py:POLICY_VERSION',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:POLICY_VERSION',
      'python-binding:src/verifier/domains/contracts/agent_ceiling_fixity.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/agent_ceiling_fixity.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/agent_ceiling_fixity.py:MECHANISM_ID',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:MECHANISM_ID',
      'python-binding:src/verifier/domains/contracts/agent_ceiling_fixity.py:SCOPE',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:SCOPE',
      'python-binding:src/verifier/domains/contracts/agent_ceiling_fixity.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:AgentCeilingFixityDescriptor',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:AgentCeilingFixityError',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:registration',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:mechanism_digest',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:agent_ceiling_fixity_policy',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:agent_ceiling_fixity_request',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:build_agent_ceiling_fixity_certificate',
      'python-export:src/verifier/domains/contracts/agent_ceiling_fixity.py:recheck_agent_ceiling_fixity_certificate',
      'python-binding:src/verifier/domains/contracts/agent_checks.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/agent_checks.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/agent_checks.py:CHECKS',
      'python-export:src/verifier/domains/contracts/agent_checks.py:CHECKS',
      'python-binding:src/verifier/domains/contracts/agent_checks.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/agent_checks.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/agent_checks.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/agent_checks.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/agent_checks.py:registration',
      'python-export:src/verifier/domains/contracts/agent_checks.py:scope',
      'python-export:src/verifier/domains/contracts/agent_checks.py:AgentDescriptor',
      'python-export:src/verifier/domains/contracts/agent_checks.py:AgentChecksError',
      'python-export:src/verifier/domains/contracts/agent_checks.py:agent_checks_policy',
      'python-export:src/verifier/domains/contracts/agent_checks.py:agent_checks_request',
      'python-export:src/verifier/domains/contracts/agent_checks.py:build_agent_checks_certificate',
      'python-export:src/verifier/domains/contracts/agent_checks.py:recheck_agent_checks_certificate')),
    ('vstd-architecture',
     ('file:src/verifier/domains/contracts/arch_resolution.py',
      'python:src/verifier/domains/contracts/arch_resolution.py:<module>',
      'python:src/verifier/domains/contracts/arch_resolution.py:ArchResolutionError',
      'python:src/verifier/domains/contracts/arch_resolution.py:registration',
      'python:src/verifier/domains/contracts/arch_resolution.py:ArchResolutionDescriptor',
      'python:src/verifier/domains/contracts/arch_resolution.py:_record',
      'python:src/verifier/domains/contracts/arch_resolution.py:_digest',
      'python:src/verifier/domains/contracts/arch_resolution.py:_name',
      'python:src/verifier/domains/contracts/arch_resolution.py:mechanism_digest',
      'python:src/verifier/domains/contracts/arch_resolution.py:_policy',
      'python:src/verifier/domains/contracts/arch_resolution.py:arch_resolution_policy',
      'python:src/verifier/domains/contracts/arch_resolution.py:_request',
      'python:src/verifier/domains/contracts/arch_resolution.py:arch_resolution_request',
      'python:src/verifier/domains/contracts/arch_resolution.py:_depth_bound',
      'python:src/verifier/domains/contracts/arch_resolution.py:_acyclic',
      'python:src/verifier/domains/contracts/arch_resolution.py:_graph',
      'python:src/verifier/domains/contracts/arch_resolution.py:_reference',
      'python:src/verifier/domains/contracts/arch_resolution.py:_catalog',
      'python:src/verifier/domains/contracts/arch_resolution.py:_resolve',
      'python:src/verifier/domains/contracts/arch_resolution.py:_evaluate',
      'python:src/verifier/domains/contracts/arch_resolution.py:_parameters',
      'python:src/verifier/domains/contracts/arch_resolution.py:_ArchResolutionMechanism',
      'python:src/verifier/domains/contracts/arch_resolution.py:_ArchResolutionMechanism.__init__',
      'python:src/verifier/domains/contracts/arch_resolution.py:_ArchResolutionMechanism.evaluate',
      'python:src/verifier/domains/contracts/arch_resolution.py:_build',
      'python:src/verifier/domains/contracts/arch_resolution.py:build_arch_resolution_certificate',
      'python:src/verifier/domains/contracts/arch_resolution.py:recheck_arch_resolution_certificate',
      'file:src/verifier/domains/contracts/arch_schedule.py',
      'python:src/verifier/domains/contracts/arch_schedule.py:<module>',
      'python:src/verifier/domains/contracts/arch_schedule.py:ArchScheduleError',
      'python:src/verifier/domains/contracts/arch_schedule.py:registration',
      'python:src/verifier/domains/contracts/arch_schedule.py:ArchScheduleDescriptor',
      'python:src/verifier/domains/contracts/arch_schedule.py:_record',
      'python:src/verifier/domains/contracts/arch_schedule.py:_digest',
      'python:src/verifier/domains/contracts/arch_schedule.py:mechanism_digest',
      'python:src/verifier/domains/contracts/arch_schedule.py:_policy',
      'python:src/verifier/domains/contracts/arch_schedule.py:arch_schedule_policy',
      'python:src/verifier/domains/contracts/arch_schedule.py:_request',
      'python:src/verifier/domains/contracts/arch_schedule.py:arch_schedule_request',
      'python:src/verifier/domains/contracts/arch_schedule.py:_decode_b64',
      'python:src/verifier/domains/contracts/arch_schedule.py:_parameters',
      'python:src/verifier/domains/contracts/arch_schedule.py:_child_graph',
      'python:src/verifier/domains/contracts/arch_schedule.py:_evaluate',
      'python:src/verifier/domains/contracts/arch_schedule.py:_ArchScheduleMechanism',
      'python:src/verifier/domains/contracts/arch_schedule.py:_ArchScheduleMechanism.__init__',
      'python:src/verifier/domains/contracts/arch_schedule.py:_ArchScheduleMechanism.evaluate',
      'python:src/verifier/domains/contracts/arch_schedule.py:_build',
      'python:src/verifier/domains/contracts/arch_schedule.py:build_arch_schedule_certificate',
      'python:src/verifier/domains/contracts/arch_schedule.py:recheck_arch_schedule_certificate',
      'file:src/verifier/domains/contracts/arch_shapes.py',
      'python:src/verifier/domains/contracts/arch_shapes.py:<module>',
      'python:src/verifier/domains/contracts/arch_shapes.py:ArchShapesError',
      'python:src/verifier/domains/contracts/arch_shapes.py:registration',
      'python:src/verifier/domains/contracts/arch_shapes.py:ArchShapesDescriptor',
      'python:src/verifier/domains/contracts/arch_shapes.py:_record',
      'python:src/verifier/domains/contracts/arch_shapes.py:_hash',
      'python:src/verifier/domains/contracts/arch_shapes.py:mechanism_digest',
      'python:src/verifier/domains/contracts/arch_shapes.py:_policy',
      'python:src/verifier/domains/contracts/arch_shapes.py:arch_shapes_policy',
      'python:src/verifier/domains/contracts/arch_shapes.py:_limits',
      'python:src/verifier/domains/contracts/arch_shapes.py:_request',
      'python:src/verifier/domains/contracts/arch_shapes.py:arch_shapes_request',
      'python:src/verifier/domains/contracts/arch_shapes.py:_shape',
      'python:src/verifier/domains/contracts/arch_shapes.py:_graph',
      'python:src/verifier/domains/contracts/arch_shapes.py:_evaluate',
      'python:src/verifier/domains/contracts/arch_shapes.py:_parameters',
      'python:src/verifier/domains/contracts/arch_shapes.py:_ArchShapesMechanism',
      'python:src/verifier/domains/contracts/arch_shapes.py:_ArchShapesMechanism.__init__',
      'python:src/verifier/domains/contracts/arch_shapes.py:_ArchShapesMechanism.evaluate',
      'python:src/verifier/domains/contracts/arch_shapes.py:_build',
      'python:src/verifier/domains/contracts/arch_shapes.py:build_arch_shapes_certificate',
      'python:src/verifier/domains/contracts/arch_shapes.py:recheck_arch_shapes_certificate',
      'python-binding:src/verifier/domains/contracts/arch_resolution.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_resolution.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/arch_resolution.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_resolution.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_resolution.py:LIBRARY_VERSION',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:LIBRARY_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_resolution.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:ArchResolutionDescriptor',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:ArchResolutionError',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:registration',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:mechanism_digest',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:arch_resolution_policy',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:arch_resolution_request',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:build_arch_resolution_certificate',
      'python-export:src/verifier/domains/contracts/arch_resolution.py:recheck_arch_resolution_certificate',
      'python-binding:src/verifier/domains/contracts/arch_schedule.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_schedule.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/arch_schedule.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_schedule.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_schedule.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:ArchScheduleDescriptor',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:ArchScheduleError',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:registration',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:arch_schedule_policy',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:arch_schedule_request',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:build_arch_schedule_certificate',
      'python-export:src/verifier/domains/contracts/arch_schedule.py:recheck_arch_schedule_certificate',
      'python-binding:src/verifier/domains/contracts/arch_shapes.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_shapes.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/arch_shapes.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_shapes.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/arch_shapes.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:ArchShapesDescriptor',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:ArchShapesError',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:registration',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:arch_shapes_policy',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:arch_shapes_request',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:build_arch_shapes_certificate',
      'python-export:src/verifier/domains/contracts/arch_shapes.py:recheck_arch_shapes_certificate')),
    ('vstd-benchmark',
     ('file:src/verifier/domains/bench.py',
      'python:src/verifier/domains/bench.py:<module>',
      'python:src/verifier/domains/bench.py:_rational',
      'python:src/verifier/domains/bench.py:oracle',
      'python:src/verifier/domains/bench.py:oracle.satisfies',
      'python:src/verifier/domains/bench.py:evaluate',
      'file:src/verifier/domains/contracts/bench_attempts.py',
      'python:src/verifier/domains/contracts/bench_attempts.py:<module>',
      'python:src/verifier/domains/contracts/bench_attempts.py:BenchAttemptsError',
      'python:src/verifier/domains/contracts/bench_attempts.py:registration',
      'python:src/verifier/domains/contracts/bench_attempts.py:BenchAttemptsDescriptor',
      'python:src/verifier/domains/contracts/bench_attempts.py:_record',
      'python:src/verifier/domains/contracts/bench_attempts.py:_hash',
      'python:src/verifier/domains/contracts/bench_attempts.py:mechanism_digest',
      'python:src/verifier/domains/contracts/bench_attempts.py:_policy',
      'python:src/verifier/domains/contracts/bench_attempts.py:bench_attempts_policy',
      'python:src/verifier/domains/contracts/bench_attempts.py:_request',
      'python:src/verifier/domains/contracts/bench_attempts.py:bench_attempts_request',
      'python:src/verifier/domains/contracts/bench_attempts.py:_name',
      'python:src/verifier/domains/contracts/bench_attempts.py:_sequence',
      'python:src/verifier/domains/contracts/bench_attempts.py:_problems',
      'python:src/verifier/domains/contracts/bench_attempts.py:_score',
      'python:src/verifier/domains/contracts/bench_attempts.py:_check',
      'python:src/verifier/domains/contracts/bench_attempts.py:_evaluate',
      'python:src/verifier/domains/contracts/bench_attempts.py:_parameters',
      'python:src/verifier/domains/contracts/bench_attempts.py:_BenchAttemptsMechanism',
      'python:src/verifier/domains/contracts/bench_attempts.py:_BenchAttemptsMechanism.__init__',
      'python:src/verifier/domains/contracts/bench_attempts.py:_BenchAttemptsMechanism.evaluate',
      'python:src/verifier/domains/contracts/bench_attempts.py:_build',
      'python:src/verifier/domains/contracts/bench_attempts.py:build_bench_attempts_certificate',
      'python:src/verifier/domains/contracts/bench_attempts.py:recheck_bench_attempts_certificate',
      'file:src/verifier/domains/contracts/bench_checks.py',
      'python:src/verifier/domains/contracts/bench_checks.py:<module>',
      'python:src/verifier/domains/contracts/bench_checks.py:_check',
      'python:src/verifier/domains/contracts/bench_checks.py:scope',
      'python:src/verifier/domains/contracts/bench_checks.py:registration',
      'python:src/verifier/domains/contracts/bench_checks.py:proposition_digest',
      'python:src/verifier/domains/contracts/bench_checks.py:BenchDescriptor',
      'python:src/verifier/domains/contracts/bench_checks.py:BenchDescriptor.CERTIFICATE_VERSION',
      'python:src/verifier/domains/contracts/bench_checks.py:BenchDescriptor.PROPOSITION_DIGEST',
      'python:src/verifier/domains/contracts/bench_checks.py:BenchChecksError',
      'python:src/verifier/domains/contracts/bench_checks.py:_record',
      'python:src/verifier/domains/contracts/bench_checks.py:_hash',
      'python:src/verifier/domains/contracts/bench_checks.py:mechanism_digest',
      'python:src/verifier/domains/contracts/bench_checks.py:_policy',
      'python:src/verifier/domains/contracts/bench_checks.py:bench_checks_policy',
      'python:src/verifier/domains/contracts/bench_checks.py:_limits',
      'python:src/verifier/domains/contracts/bench_checks.py:_request',
      'python:src/verifier/domains/contracts/bench_checks.py:bench_checks_request',
      'python:src/verifier/domains/contracts/bench_checks.py:_evaluate',
      'python:src/verifier/domains/contracts/bench_checks.py:_parameters',
      'python:src/verifier/domains/contracts/bench_checks.py:_BenchChecksMechanism',
      'python:src/verifier/domains/contracts/bench_checks.py:_BenchChecksMechanism.__init__',
      'python:src/verifier/domains/contracts/bench_checks.py:_BenchChecksMechanism.evaluate',
      'python:src/verifier/domains/contracts/bench_checks.py:_build',
      'python:src/verifier/domains/contracts/bench_checks.py:build_bench_checks_certificate',
      'python:src/verifier/domains/contracts/bench_checks.py:recheck_bench_checks_certificate',
      'file:src/verifier/domains/contracts/bench_checks_projection.py',
      'python:src/verifier/domains/contracts/bench_checks_projection.py:<module>',
      'python:src/verifier/domains/contracts/bench_checks_projection.py:BenchChecksProjectionRefusal',
      'python:src/verifier/domains/contracts/bench_checks_projection.py:_text_digest',
      'python:src/verifier/domains/contracts/bench_checks_projection.py:installed_source_bindings',
      'python:src/verifier/domains/contracts/bench_checks_projection.py:accepted_projection',
      'python:src/verifier/domains/contracts/bench_checks_projection.py:project_registration',
      'python:src/verifier/domains/contracts/bench_checks_projection.py:bounded_accounting',
      'python-binding:src/verifier/domains/contracts/bench_attempts.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/bench_attempts.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/bench_attempts.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/bench_attempts.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/bench_attempts.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/bench_attempts.py:OBLIGATION_ROW',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:OBLIGATION_ROW',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:BenchAttemptsDescriptor',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:BenchAttemptsError',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:registration',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:bench_attempts_policy',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:bench_attempts_request',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:build_bench_attempts_certificate',
      'python-export:src/verifier/domains/contracts/bench_attempts.py:recheck_bench_attempts_certificate',
      'python-binding:src/verifier/domains/contracts/bench_checks.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/bench_checks.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/bench_checks.py:CHECKS',
      'python-export:src/verifier/domains/contracts/bench_checks.py:CHECKS',
      'python-binding:src/verifier/domains/contracts/bench_checks.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/bench_checks.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/bench_checks.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/bench_checks.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/bench_checks.py:registration',
      'python-export:src/verifier/domains/contracts/bench_checks.py:scope',
      'python-export:src/verifier/domains/contracts/bench_checks.py:BenchDescriptor',
      'python-export:src/verifier/domains/contracts/bench_checks.py:BenchChecksError',
      'python-export:src/verifier/domains/contracts/bench_checks.py:bench_checks_policy',
      'python-export:src/verifier/domains/contracts/bench_checks.py:bench_checks_request',
      'python-export:src/verifier/domains/contracts/bench_checks.py:build_bench_checks_certificate',
      'python-export:src/verifier/domains/contracts/bench_checks.py:recheck_bench_checks_certificate')),
    ('vstd-bot',
     ('file:src/verifier/domains/bot.py',
      'python:src/verifier/domains/bot.py:<module>',
      'python:src/verifier/domains/bot.py:parts',
      'python:src/verifier/domains/bot.py:alignment',
      'python:src/verifier/domains/bot.py:invocations',
      'python:src/verifier/domains/bot.py:loop',
      'python:src/verifier/domains/bot.py:containment',
      'python:src/verifier/domains/bot.py:evaluate',
      'file:src/verifier/domains/contracts/bot_checks.py',
      'python:src/verifier/domains/contracts/bot_checks.py:<module>',
      'python:src/verifier/domains/contracts/bot_checks.py:_check',
      'python:src/verifier/domains/contracts/bot_checks.py:scope',
      'python:src/verifier/domains/contracts/bot_checks.py:registration',
      'python:src/verifier/domains/contracts/bot_checks.py:proposition_digest',
      'python:src/verifier/domains/contracts/bot_checks.py:BotDescriptor',
      'python:src/verifier/domains/contracts/bot_checks.py:BotDescriptor.CERTIFICATE_VERSION',
      'python:src/verifier/domains/contracts/bot_checks.py:BotDescriptor.PROPOSITION_DIGEST',
      'python:src/verifier/domains/contracts/bot_checks.py:BotChecksError',
      'python:src/verifier/domains/contracts/bot_checks.py:_record',
      'python:src/verifier/domains/contracts/bot_checks.py:_hash',
      'python:src/verifier/domains/contracts/bot_checks.py:mechanism_digest',
      'python:src/verifier/domains/contracts/bot_checks.py:_policy',
      'python:src/verifier/domains/contracts/bot_checks.py:bot_checks_policy',
      'python:src/verifier/domains/contracts/bot_checks.py:_limits',
      'python:src/verifier/domains/contracts/bot_checks.py:_request',
      'python:src/verifier/domains/contracts/bot_checks.py:bot_checks_request',
      'python:src/verifier/domains/contracts/bot_checks.py:_evaluate',
      'python:src/verifier/domains/contracts/bot_checks.py:_evaluate.direct',
      'python:src/verifier/domains/contracts/bot_checks.py:_parameters',
      'python:src/verifier/domains/contracts/bot_checks.py:_BotChecksMechanism',
      'python:src/verifier/domains/contracts/bot_checks.py:_BotChecksMechanism.__init__',
      'python:src/verifier/domains/contracts/bot_checks.py:_BotChecksMechanism.evaluate',
      'python:src/verifier/domains/contracts/bot_checks.py:_build',
      'python:src/verifier/domains/contracts/bot_checks.py:build_bot_checks_certificate',
      'python:src/verifier/domains/contracts/bot_checks.py:recheck_bot_checks_certificate',
      'file:src/verifier/domains/contracts/bot_inherited_ceiling.py',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:<module>',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:BotInheritedCeilingError',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:registration',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:BotInheritedCeilingDescriptor',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_record',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_hash',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:mechanism_digest',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_policy',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:bot_inherited_ceiling_policy',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_limits',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_request',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:bot_inherited_ceiling_request',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_evaluate',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_parameters',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_BotInheritedCeilingMechanism',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_BotInheritedCeilingMechanism.__init__',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_BotInheritedCeilingMechanism.evaluate',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:_build',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:build_bot_inherited_ceiling_certificate',
      'python:src/verifier/domains/contracts/bot_inherited_ceiling.py:recheck_bot_inherited_ceiling_certificate',
      'python-binding:src/verifier/domains/contracts/bot_checks.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/bot_checks.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/bot_checks.py:CHECKS',
      'python-export:src/verifier/domains/contracts/bot_checks.py:CHECKS',
      'python-binding:src/verifier/domains/contracts/bot_checks.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/bot_checks.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/bot_checks.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/bot_checks.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/bot_checks.py:registration',
      'python-export:src/verifier/domains/contracts/bot_checks.py:scope',
      'python-export:src/verifier/domains/contracts/bot_checks.py:BotDescriptor',
      'python-export:src/verifier/domains/contracts/bot_checks.py:BotChecksError',
      'python-export:src/verifier/domains/contracts/bot_checks.py:bot_checks_policy',
      'python-export:src/verifier/domains/contracts/bot_checks.py:bot_checks_request',
      'python-export:src/verifier/domains/contracts/bot_checks.py:build_bot_checks_certificate',
      'python-export:src/verifier/domains/contracts/bot_checks.py:recheck_bot_checks_certificate',
      'python-binding:src/verifier/domains/contracts/bot_inherited_ceiling.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/bot_inherited_ceiling.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/bot_inherited_ceiling.py:REQUEST_VERSION',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:REQUEST_VERSION',
      'python-binding:src/verifier/domains/contracts/bot_inherited_ceiling.py:POLICY_VERSION',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:POLICY_VERSION',
      'python-binding:src/verifier/domains/contracts/bot_inherited_ceiling.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/bot_inherited_ceiling.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/bot_inherited_ceiling.py:MECHANISM_ID',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:MECHANISM_ID',
      'python-binding:src/verifier/domains/contracts/bot_inherited_ceiling.py:SCOPE',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:SCOPE',
      'python-binding:src/verifier/domains/contracts/bot_inherited_ceiling.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:BotInheritedCeilingDescriptor',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:BotInheritedCeilingError',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:registration',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:mechanism_digest',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:bot_inherited_ceiling_policy',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:bot_inherited_ceiling_request',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:build_bot_inherited_ceiling_certificate',
      'python-export:src/verifier/domains/contracts/bot_inherited_ceiling.py:recheck_bot_inherited_ceiling_certificate')),
    ('vstd-collective',
     ('file:src/verifier/domains/collective.py',
      'python:src/verifier/domains/collective.py:<module>',
      'python:src/verifier/domains/collective.py:_names',
      'python:src/verifier/domains/collective.py:_graph',
      'python:src/verifier/domains/collective.py:_decisions',
      'python:src/verifier/domains/collective.py:evaluate',
      'file:src/verifier/domains/contracts/collective_closure.py',
      'python:src/verifier/domains/contracts/collective_closure.py:<module>',
      'python:src/verifier/domains/contracts/collective_closure.py:CollectiveClosureError',
      'python:src/verifier/domains/contracts/collective_closure.py:CollectiveClosureUnavailable',
      'python:src/verifier/domains/contracts/collective_closure.py:registration',
      'python:src/verifier/domains/contracts/collective_closure.py:CollectiveClosureDescriptor',
      'python:src/verifier/domains/contracts/collective_closure.py:_record',
      'python:src/verifier/domains/contracts/collective_closure.py:_hash',
      'python:src/verifier/domains/contracts/collective_closure.py:_owned',
      'python:src/verifier/domains/contracts/collective_closure.py:mechanism_digest',
      'python:src/verifier/domains/contracts/collective_closure.py:_policy',
      'python:src/verifier/domains/contracts/collective_closure.py:collective_closure_policy',
      'python:src/verifier/domains/contracts/collective_closure.py:_request',
      'python:src/verifier/domains/contracts/collective_closure.py:collective_closure_request',
      'python:src/verifier/domains/contracts/collective_closure.py:_committed',
      'python:src/verifier/domains/contracts/collective_closure.py:_protocol',
      'python:src/verifier/domains/contracts/collective_closure.py:_native_boundary',
      'python:src/verifier/domains/contracts/collective_closure.py:_static',
      'python:src/verifier/domains/contracts/collective_closure.py:_declared_ledger',
      'python:src/verifier/domains/contracts/collective_closure.py:_evaluate',
      'python:src/verifier/domains/contracts/collective_closure.py:_parameters',
      'python:src/verifier/domains/contracts/collective_closure.py:_CollectiveClosureMechanism',
      'python:src/verifier/domains/contracts/collective_closure.py:_CollectiveClosureMechanism.__init__',
      'python:src/verifier/domains/contracts/collective_closure.py:_CollectiveClosureMechanism.evaluate',
      'python:src/verifier/domains/contracts/collective_closure.py:_build',
      'python:src/verifier/domains/contracts/collective_closure.py:build_collective_closure_certificate',
      'python:src/verifier/domains/contracts/collective_closure.py:recheck_collective_closure_certificate',
      'file:src/verifier/domains/contracts/collective_constraints.py',
      'python:src/verifier/domains/contracts/collective_constraints.py:<module>',
      'python:src/verifier/domains/contracts/collective_constraints.py:CollectiveConstraintsError',
      'python:src/verifier/domains/contracts/collective_constraints.py:CollectiveConstraintsUnavailable',
      'python:src/verifier/domains/contracts/collective_constraints.py:registration',
      'python:src/verifier/domains/contracts/collective_constraints.py:CollectiveConstraintsDescriptor',
      'python:src/verifier/domains/contracts/collective_constraints.py:_record',
      'python:src/verifier/domains/contracts/collective_constraints.py:_hash',
      'python:src/verifier/domains/contracts/collective_constraints.py:_name',
      'python:src/verifier/domains/contracts/collective_constraints.py:_members',
      'python:src/verifier/domains/contracts/collective_constraints.py:mechanism_digest',
      'python:src/verifier/domains/contracts/collective_constraints.py:_policy',
      'python:src/verifier/domains/contracts/collective_constraints.py:collective_constraints_policy',
      'python:src/verifier/domains/contracts/collective_constraints.py:_request',
      'python:src/verifier/domains/contracts/collective_constraints.py:collective_constraints_request',
      'python:src/verifier/domains/contracts/collective_constraints.py:_depth',
      'python:src/verifier/domains/contracts/collective_constraints.py:_evaluate',
      'python:src/verifier/domains/contracts/collective_constraints.py:_parameters',
      'python:src/verifier/domains/contracts/collective_constraints.py:_CollectiveConstraintsMechanism',
      'python:src/verifier/domains/contracts/collective_constraints.py:_CollectiveConstraintsMechanism.__init__',
      'python:src/verifier/domains/contracts/collective_constraints.py:_CollectiveConstraintsMechanism.evaluate',
      'python:src/verifier/domains/contracts/collective_constraints.py:_build',
      'python:src/verifier/domains/contracts/collective_constraints.py:build_collective_constraints_certificate',
      'python:src/verifier/domains/contracts/collective_constraints.py:recheck_collective_constraints_certificate',
      'file:src/verifier/domains/contracts/collective_lifecycle.py',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:<module>',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:CollectiveLifecycleError',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:registration',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:CollectiveLifecycleDescriptor',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_record',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_hash',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_name',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_time',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:mechanism_digest',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_policy',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:collective_lifecycle_policy',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_request',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:collective_lifecycle_request',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_child_objects',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_transition',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_evaluate',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_parameters',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_CollectiveLifecycleMechanism',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_CollectiveLifecycleMechanism.__init__',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_CollectiveLifecycleMechanism.evaluate',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:_build',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:build_collective_lifecycle_certificate',
      'python:src/verifier/domains/contracts/collective_lifecycle.py:recheck_collective_lifecycle_certificate',
      'python-binding:src/verifier/domains/contracts/collective_closure.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/collective_closure.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_closure.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/collective_closure.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/collective_closure.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/collective_closure.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_closure.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/collective_closure.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_closure.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/collective_closure.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/collective_closure.py:PROTOCOL_VERSION',
      'python-export:src/verifier/domains/contracts/collective_closure.py:PROTOCOL_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_closure.py:SCOPE',
      'python-export:src/verifier/domains/contracts/collective_closure.py:SCOPE',
      'python-export:src/verifier/domains/contracts/collective_closure.py:CollectiveClosureDescriptor',
      'python-export:src/verifier/domains/contracts/collective_closure.py:CollectiveClosureError',
      'python-export:src/verifier/domains/contracts/collective_closure.py:CollectiveClosureUnavailable',
      'python-export:src/verifier/domains/contracts/collective_closure.py:registration',
      'python-export:src/verifier/domains/contracts/collective_closure.py:mechanism_digest',
      'python-export:src/verifier/domains/contracts/collective_closure.py:collective_closure_policy',
      'python-export:src/verifier/domains/contracts/collective_closure.py:collective_closure_request',
      'python-export:src/verifier/domains/contracts/collective_closure.py:build_collective_closure_certificate',
      'python-export:src/verifier/domains/contracts/collective_closure.py:recheck_collective_closure_certificate',
      'python-binding:src/verifier/domains/contracts/collective_constraints.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_constraints.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/collective_constraints.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_constraints.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_constraints.py:CONSTRAINTS_VERSION',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:CONSTRAINTS_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_constraints.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:CollectiveConstraintsDescriptor',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:CollectiveConstraintsError',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:CollectiveConstraintsUnavailable',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:registration',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:mechanism_digest',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:collective_constraints_policy',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:collective_constraints_request',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:build_collective_constraints_certificate',
      'python-export:src/verifier/domains/contracts/collective_constraints.py:recheck_collective_constraints_certificate',
      'python-binding:src/verifier/domains/contracts/collective_lifecycle.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_lifecycle.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/collective_lifecycle.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_lifecycle.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/collective_lifecycle.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:CollectiveLifecycleDescriptor',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:CollectiveLifecycleError',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:registration',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:mechanism_digest',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:collective_lifecycle_policy',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:collective_lifecycle_request',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:build_collective_lifecycle_certificate',
      'python-export:src/verifier/domains/contracts/collective_lifecycle.py:recheck_collective_lifecycle_certificate')),
    ('vstd-human',
     ('file:src/verifier/domains/contracts/human_no_composition.py',
      'python:src/verifier/domains/contracts/human_no_composition.py:<module>',
      'python:src/verifier/domains/contracts/human_no_composition.py:HumanNoCompositionError',
      'python:src/verifier/domains/contracts/human_no_composition.py:registration',
      'python:src/verifier/domains/contracts/human_no_composition.py:HumanNoCompositionDescriptor',
      'python:src/verifier/domains/contracts/human_no_composition.py:_record',
      'python:src/verifier/domains/contracts/human_no_composition.py:_hash',
      'python:src/verifier/domains/contracts/human_no_composition.py:mechanism_digest',
      'python:src/verifier/domains/contracts/human_no_composition.py:_policy',
      'python:src/verifier/domains/contracts/human_no_composition.py:human_no_composition_policy',
      'python:src/verifier/domains/contracts/human_no_composition.py:_limits',
      'python:src/verifier/domains/contracts/human_no_composition.py:_request',
      'python:src/verifier/domains/contracts/human_no_composition.py:human_no_composition_request',
      'python:src/verifier/domains/contracts/human_no_composition.py:_text',
      'python:src/verifier/domains/contracts/human_no_composition.py:_arrangements',
      'python:src/verifier/domains/contracts/human_no_composition.py:_evaluate',
      'python:src/verifier/domains/contracts/human_no_composition.py:_parameters',
      'python:src/verifier/domains/contracts/human_no_composition.py:_HumanNoCompositionMechanism',
      'python:src/verifier/domains/contracts/human_no_composition.py:_HumanNoCompositionMechanism.__init__',
      'python:src/verifier/domains/contracts/human_no_composition.py:_HumanNoCompositionMechanism.evaluate',
      'python:src/verifier/domains/contracts/human_no_composition.py:_build',
      'python:src/verifier/domains/contracts/human_no_composition.py:build_human_no_composition_certificate',
      'python:src/verifier/domains/contracts/human_no_composition.py:recheck_human_no_composition_certificate',
      'file:src/verifier/domains/contracts/human_population_declaration.py',
      'python:src/verifier/domains/contracts/human_population_declaration.py:<module>',
      'python:src/verifier/domains/contracts/human_population_declaration.py:HumanPopulationDeclarationError',
      'python:src/verifier/domains/contracts/human_population_declaration.py:registration',
      'python:src/verifier/domains/contracts/human_population_declaration.py:HumanPopulationDeclarationDescriptor',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_record',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_hash',
      'python:src/verifier/domains/contracts/human_population_declaration.py:mechanism_digest',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_policy',
      'python:src/verifier/domains/contracts/human_population_declaration.py:human_population_declaration_policy',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_limits',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_request',
      'python:src/verifier/domains/contracts/human_population_declaration.py:human_population_declaration_request',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_text',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_assertion',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_evaluate',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_parameters',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_HumanPopulationDeclarationMechanism',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_HumanPopulationDeclarationMechanism.__init__',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_HumanPopulationDeclarationMechanism.evaluate',
      'python:src/verifier/domains/contracts/human_population_declaration.py:_build',
      'python:src/verifier/domains/contracts/human_population_declaration.py:build_human_population_declaration_certificate',
      'python:src/verifier/domains/contracts/human_population_declaration.py:recheck_human_population_declaration_certificate',
      'file:src/verifier/domains/contracts/human_template_irreversibility.py',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:<module>',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:HumanTemplateIrreversibilityError',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:registration',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:HumanTemplateIrreversibilityDescriptor',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_record',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_hash',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:mechanism_digest',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_policy',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:human_template_irreversibility_policy',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_limits',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_request',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:human_template_irreversibility_request',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_text',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_position',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_template_log',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_evaluate',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_parameters',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_HumanTemplateIrreversibilityMechanism',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_HumanTemplateIrreversibilityMechanism.__init__',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_HumanTemplateIrreversibilityMechanism.evaluate',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:_build',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:build_human_template_irreversibility_certificate',
      'python:src/verifier/domains/contracts/human_template_irreversibility.py:recheck_human_template_irreversibility_certificate',
      'file:src/verifier/domains/human.py',
      'python:src/verifier/domains/human.py:<module>',
      'python:src/verifier/domains/human.py:_assertion',
      'python:src/verifier/domains/human.py:evaluate',
      'python-binding:src/verifier/domains/contracts/human_no_composition.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/human_no_composition.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/human_no_composition.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/human_no_composition.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/human_no_composition.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/human_no_composition.py:ROW',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:ROW',
      'python-binding:src/verifier/domains/contracts/human_no_composition.py:PREREQUISITE_ROWS',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:PREREQUISITE_ROWS',
      'python-binding:src/verifier/domains/contracts/human_no_composition.py:ARRANGING_KINDS',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:ARRANGING_KINDS',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:HumanNoCompositionDescriptor',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:HumanNoCompositionError',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:registration',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:human_no_composition_policy',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:human_no_composition_request',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:build_human_no_composition_certificate',
      'python-export:src/verifier/domains/contracts/human_no_composition.py:recheck_human_no_composition_certificate',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:ROW',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:ROW',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:PREREQUISITE_ROWS',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:PREREQUISITE_ROWS',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:CITED_ROWS',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:CITED_ROWS',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:EVIDENCE_CLASSES',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:EVIDENCE_CLASSES',
      'python-binding:src/verifier/domains/contracts/human_population_declaration.py:GLOBAL_POPULATIONS',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:GLOBAL_POPULATIONS',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:HumanPopulationDeclarationDescriptor',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:HumanPopulationDeclarationError',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:registration',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:human_population_declaration_policy',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:human_population_declaration_request',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:build_human_population_declaration_certificate',
      'python-export:src/verifier/domains/contracts/human_population_declaration.py:recheck_human_population_declaration_certificate',
      'python-binding:src/verifier/domains/contracts/human_template_irreversibility.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/human_template_irreversibility.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/human_template_irreversibility.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/human_template_irreversibility.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/human_template_irreversibility.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/human_template_irreversibility.py:ROW',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:ROW',
      'python-binding:src/verifier/domains/contracts/human_template_irreversibility.py:PREREQUISITE_ROWS',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:PREREQUISITE_ROWS',
      'python-binding:src/verifier/domains/contracts/human_template_irreversibility.py:EVIDENCE_CLASSES',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:EVIDENCE_CLASSES',
      'python-binding:src/verifier/domains/contracts/human_template_irreversibility.py:RESTORATIVE_EVENTS',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:RESTORATIVE_EVENTS',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:HumanTemplateIrreversibilityDescriptor',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:HumanTemplateIrreversibilityError',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:registration',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:human_template_irreversibility_policy',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:human_template_irreversibility_request',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:build_human_template_irreversibility_certificate',
      'python-export:src/verifier/domains/contracts/human_template_irreversibility.py:recheck_human_template_irreversibility_certificate')),
    ('vstd-receipt',
     ('file:src/verifier/domains/contracts/receipt_authenticity.py',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:<module>',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:ReceiptAuthenticityError',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_SignatureBackendUnavailable',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:registration',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:ReceiptAuthenticityDescriptor',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:mechanism_digest',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_record',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_digest',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_time',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_text',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_policy',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:receipt_authenticity_policy',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_request',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:receipt_authenticity_request',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:receipt_authenticity_payload',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:receipt_authenticity_signing_bytes',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_verify_signature',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_positive_observations',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_evaluate',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_Mechanism',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_Mechanism.__init__',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_Mechanism.evaluate',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:_build',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:build_receipt_authenticity_certificate',
      'python:src/verifier/domains/contracts/receipt_authenticity.py:recheck_receipt_authenticity_certificate',
      'file:src/verifier/domains/contracts/receipt_chain.py',
      'python:src/verifier/domains/contracts/receipt_chain.py:<module>',
      'python:src/verifier/domains/contracts/receipt_chain.py:ReceiptChainError',
      'python:src/verifier/domains/contracts/receipt_chain.py:_record',
      'python:src/verifier/domains/contracts/receipt_chain.py:_digest',
      'python:src/verifier/domains/contracts/receipt_chain.py:_domain',
      'python:src/verifier/domains/contracts/receipt_chain.py:_object_id',
      'python:src/verifier/domains/contracts/receipt_chain.py:mechanism_digest',
      'python:src/verifier/domains/contracts/receipt_chain.py:_policy',
      'python:src/verifier/domains/contracts/receipt_chain.py:receipt_chain_policy',
      'python:src/verifier/domains/contracts/receipt_chain.py:_request',
      'python:src/verifier/domains/contracts/receipt_chain.py:receipt_chain_request',
      'python:src/verifier/domains/contracts/receipt_chain.py:_evaluate_chain',
      'python:src/verifier/domains/contracts/receipt_chain.py:_ReceiptChainMechanism',
      'python:src/verifier/domains/contracts/receipt_chain.py:_ReceiptChainMechanism.__init__',
      'python:src/verifier/domains/contracts/receipt_chain.py:_ReceiptChainMechanism.evaluate',
      'python:src/verifier/domains/contracts/receipt_chain.py:_parameters',
      'python:src/verifier/domains/contracts/receipt_chain.py:_build',
      'python:src/verifier/domains/contracts/receipt_chain.py:build_receipt_chain_certificate',
      'python:src/verifier/domains/contracts/receipt_chain.py:recheck_receipt_chain_certificate',
      'file:src/verifier/domains/contracts/receipt_prerequisite_closure.py',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:<module>',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:ReceiptPrerequisiteClosureError',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:registration',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:ReceiptPrerequisiteClosureDescriptor',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_record',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:mechanism_digest',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_policy',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:receipt_prerequisite_closure_policy',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_children',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_request',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:receipt_prerequisite_closure_request',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_child_record',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_replay_children',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_check_cone',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_parameters',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_evaluate',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_ReceiptPrerequisiteClosureMechanism',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_ReceiptPrerequisiteClosureMechanism.__init__',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_ReceiptPrerequisiteClosureMechanism.evaluate',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:_build',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:build_receipt_prerequisite_closure_certificate',
      'python:src/verifier/domains/contracts/receipt_prerequisite_closure.py:recheck_receipt_prerequisite_closure_certificate',
      'file:src/verifier/domains/contracts/receipt_statics.py',
      'python:src/verifier/domains/contracts/receipt_statics.py:<module>',
      'python:src/verifier/domains/contracts/receipt_statics.py:ReceiptStaticsError',
      'python:src/verifier/domains/contracts/receipt_statics.py:registration',
      'python:src/verifier/domains/contracts/receipt_statics.py:ReceiptStaticsDescriptor',
      'python:src/verifier/domains/contracts/receipt_statics.py:_record',
      'python:src/verifier/domains/contracts/receipt_statics.py:mechanism_digest',
      'python:src/verifier/domains/contracts/receipt_statics.py:_policy',
      'python:src/verifier/domains/contracts/receipt_statics.py:receipt_statics_policy',
      'python:src/verifier/domains/contracts/receipt_statics.py:subject_text',
      'python:src/verifier/domains/contracts/receipt_statics.py:_request',
      'python:src/verifier/domains/contracts/receipt_statics.py:receipt_statics_request',
      'python:src/verifier/domains/contracts/receipt_statics.py:decode_b64',
      'python:src/verifier/domains/contracts/receipt_statics.py:_names',
      'python:src/verifier/domains/contracts/receipt_statics.py:_row',
      'python:src/verifier/domains/contracts/receipt_statics.py:_text',
      'python:src/verifier/domains/contracts/receipt_statics.py:_flag',
      'python:src/verifier/domains/contracts/receipt_statics.py:_integer',
      'python:src/verifier/domains/contracts/receipt_statics.py:_texts',
      'python:src/verifier/domains/contracts/receipt_statics.py:_text_map',
      'python:src/verifier/domains/contracts/receipt_statics.py:_json_object',
      'python:src/verifier/domains/contracts/receipt_statics.py:_enum',
      'python:src/verifier/domains/contracts/receipt_statics.py:_claim',
      'python:src/verifier/domains/contracts/receipt_statics.py:_evidence',
      'python:src/verifier/domains/contracts/receipt_statics.py:_basis',
      'python:src/verifier/domains/contracts/receipt_statics.py:_sat',
      'python:src/verifier/domains/contracts/receipt_statics.py:_grounding',
      'python:src/verifier/domains/contracts/receipt_statics.py:_audit',
      'python:src/verifier/domains/contracts/receipt_statics.py:_provenance',
      'python:src/verifier/domains/contracts/receipt_statics.py:_execution',
      'python:src/verifier/domains/contracts/receipt_statics.py:decode_vstd1_receipt',
      'python:src/verifier/domains/contracts/receipt_statics.py:check_receipt_statics',
      'python:src/verifier/domains/contracts/receipt_statics.py:_parameters',
      'python:src/verifier/domains/contracts/receipt_statics.py:_evaluate',
      'python:src/verifier/domains/contracts/receipt_statics.py:_ReceiptStaticsMechanism',
      'python:src/verifier/domains/contracts/receipt_statics.py:_ReceiptStaticsMechanism.__init__',
      'python:src/verifier/domains/contracts/receipt_statics.py:_ReceiptStaticsMechanism.evaluate',
      'python:src/verifier/domains/contracts/receipt_statics.py:_build',
      'python:src/verifier/domains/contracts/receipt_statics.py:build_receipt_statics_certificate',
      'python:src/verifier/domains/contracts/receipt_statics.py:recheck_receipt_statics_certificate',
      'file:src/verifier/domains/contracts/receipt_validation_replay.py',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:<module>',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:ReceiptValidationReplayError',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:registration',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:ReceiptValidationReplayDescriptor',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_record',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:mechanism_digest',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_policy',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:receipt_validation_replay_policy',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_request',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:receipt_validation_replay_request',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_file_digest',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_installed_tcb',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_search_bound',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_parameters',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_evaluate',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_ReceiptValidationReplayMechanism',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_ReceiptValidationReplayMechanism.__init__',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_ReceiptValidationReplayMechanism.evaluate',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:_build',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:build_receipt_validation_replay_certificate',
      'python:src/verifier/domains/contracts/receipt_validation_replay.py:recheck_receipt_validation_replay_certificate',
      'python-binding:src/verifier/domains/contracts/receipt_chain.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_chain.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/receipt_chain.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_chain.py:PROPOSITION',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:PROPOSITION',
      'python-binding:src/verifier/domains/contracts/receipt_chain.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:ReceiptChainError',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:receipt_chain_policy',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:receipt_chain_request',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:build_receipt_chain_certificate',
      'python-export:src/verifier/domains/contracts/receipt_chain.py:recheck_receipt_chain_certificate',
      'python-binding:src/verifier/domains/contracts/receipt_prerequisite_closure.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_prerequisite_closure.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/receipt_prerequisite_closure.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_prerequisite_closure.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_prerequisite_closure.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/receipt_prerequisite_closure.py:MAX_CHILDREN',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:MAX_CHILDREN',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:ReceiptPrerequisiteClosureDescriptor',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:ReceiptPrerequisiteClosureError',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:registration',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:receipt_prerequisite_closure_policy',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:receipt_prerequisite_closure_request',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:build_receipt_prerequisite_closure_certificate',
      'python-export:src/verifier/domains/contracts/receipt_prerequisite_closure.py:recheck_receipt_prerequisite_closure_certificate',
      'python-binding:src/verifier/domains/contracts/receipt_statics.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_statics.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/receipt_statics.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_statics.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_statics.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/receipt_statics.py:RECORD_FIELDS',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:RECORD_FIELDS',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:ReceiptStaticsDescriptor',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:ReceiptStaticsError',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:registration',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:receipt_statics_policy',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:receipt_statics_request',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:decode_b64',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:decode_vstd1_receipt',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:check_receipt_statics',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:build_receipt_statics_certificate',
      'python-export:src/verifier/domains/contracts/receipt_statics.py:recheck_receipt_statics_certificate',
      'python-binding:src/verifier/domains/contracts/receipt_validation_replay.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_validation_replay.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/receipt_validation_replay.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_validation_replay.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/receipt_validation_replay.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/receipt_validation_replay.py:REPLAYED_FIELDS',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:REPLAYED_FIELDS',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:ReceiptValidationReplayDescriptor',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:ReceiptValidationReplayError',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:registration',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:receipt_validation_replay_policy',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:receipt_validation_replay_request',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:build_receipt_validation_replay_certificate',
      'python-export:src/verifier/domains/contracts/receipt_validation_replay.py:recheck_receipt_validation_replay_certificate')),
    ('vstd-role',
     ('file:src/verifier/domains/contracts/role_closure.py',
      'python:src/verifier/domains/contracts/role_closure.py:<module>',
      'python:src/verifier/domains/contracts/role_closure.py:RoleClosureError',
      'python:src/verifier/domains/contracts/role_closure.py:RoleClosureUnavailable',
      'python:src/verifier/domains/contracts/role_closure.py:registration',
      'python:src/verifier/domains/contracts/role_closure.py:RoleClosureDescriptor',
      'python:src/verifier/domains/contracts/role_closure.py:_record',
      'python:src/verifier/domains/contracts/role_closure.py:_hash',
      'python:src/verifier/domains/contracts/role_closure.py:_owned',
      'python:src/verifier/domains/contracts/role_closure.py:mechanism_digest',
      'python:src/verifier/domains/contracts/role_closure.py:_policy',
      'python:src/verifier/domains/contracts/role_closure.py:role_closure_policy',
      'python:src/verifier/domains/contracts/role_closure.py:_instant',
      'python:src/verifier/domains/contracts/role_closure.py:_request',
      'python:src/verifier/domains/contracts/role_closure.py:role_closure_request',
      'python:src/verifier/domains/contracts/role_closure.py:_component',
      'python:src/verifier/domains/contracts/role_closure.py:_names',
      'python:src/verifier/domains/contracts/role_closure.py:_native_boundary',
      'python:src/verifier/domains/contracts/role_closure.py:_child_data',
      'python:src/verifier/domains/contracts/role_closure.py:_snapshots',
      'python:src/verifier/domains/contracts/role_closure.py:_evaluate',
      'python:src/verifier/domains/contracts/role_closure.py:_parameters',
      'python:src/verifier/domains/contracts/role_closure.py:_RoleClosureMechanism',
      'python:src/verifier/domains/contracts/role_closure.py:_RoleClosureMechanism.__init__',
      'python:src/verifier/domains/contracts/role_closure.py:_RoleClosureMechanism.evaluate',
      'python:src/verifier/domains/contracts/role_closure.py:_build',
      'python:src/verifier/domains/contracts/role_closure.py:build_role_closure_certificate',
      'python:src/verifier/domains/contracts/role_closure.py:recheck_role_closure_certificate',
      'file:src/verifier/domains/contracts/role_constraints.py',
      'python:src/verifier/domains/contracts/role_constraints.py:<module>',
      'python:src/verifier/domains/contracts/role_constraints.py:RoleConstraintsError',
      'python:src/verifier/domains/contracts/role_constraints.py:RoleConstraintsUnavailable',
      'python:src/verifier/domains/contracts/role_constraints.py:registration',
      'python:src/verifier/domains/contracts/role_constraints.py:RoleConstraintsDescriptor',
      'python:src/verifier/domains/contracts/role_constraints.py:_record',
      'python:src/verifier/domains/contracts/role_constraints.py:_hash',
      'python:src/verifier/domains/contracts/role_constraints.py:mechanism_digest',
      'python:src/verifier/domains/contracts/role_constraints.py:_policy',
      'python:src/verifier/domains/contracts/role_constraints.py:role_constraints_policy',
      'python:src/verifier/domains/contracts/role_constraints.py:_request',
      'python:src/verifier/domains/contracts/role_constraints.py:role_constraints_request',
      'python:src/verifier/domains/contracts/role_constraints.py:_text',
      'python:src/verifier/domains/contracts/role_constraints.py:_strings',
      'python:src/verifier/domains/contracts/role_constraints.py:_rows',
      'python:src/verifier/domains/contracts/role_constraints.py:_preflight_depth',
      'python:src/verifier/domains/contracts/role_constraints.py:_evaluate',
      'python:src/verifier/domains/contracts/role_constraints.py:_evaluate.leaves',
      'python:src/verifier/domains/contracts/role_constraints.py:_parameters',
      'python:src/verifier/domains/contracts/role_constraints.py:_RoleConstraintsMechanism',
      'python:src/verifier/domains/contracts/role_constraints.py:_RoleConstraintsMechanism.__init__',
      'python:src/verifier/domains/contracts/role_constraints.py:_RoleConstraintsMechanism.evaluate',
      'python:src/verifier/domains/contracts/role_constraints.py:_build',
      'python:src/verifier/domains/contracts/role_constraints.py:build_role_constraints_certificate',
      'python:src/verifier/domains/contracts/role_constraints.py:recheck_role_constraints_certificate',
      'file:src/verifier/domains/contracts/role_lifecycle.py',
      'python:src/verifier/domains/contracts/role_lifecycle.py:<module>',
      'python:src/verifier/domains/contracts/role_lifecycle.py:RoleLifecycleError',
      'python:src/verifier/domains/contracts/role_lifecycle.py:RoleLifecycleUnavailable',
      'python:src/verifier/domains/contracts/role_lifecycle.py:registration',
      'python:src/verifier/domains/contracts/role_lifecycle.py:RoleLifecycleDescriptor',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_record',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_hash',
      'python:src/verifier/domains/contracts/role_lifecycle.py:mechanism_digest',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_policy',
      'python:src/verifier/domains/contracts/role_lifecycle.py:role_lifecycle_policy',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_request',
      'python:src/verifier/domains/contracts/role_lifecycle.py:role_lifecycle_request',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_decode',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_protocol',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_endpoint',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_evaluate',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_parameters',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_RoleLifecycleMechanism',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_RoleLifecycleMechanism.__init__',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_RoleLifecycleMechanism.evaluate',
      'python:src/verifier/domains/contracts/role_lifecycle.py:_build',
      'python:src/verifier/domains/contracts/role_lifecycle.py:build_role_lifecycle_certificate',
      'python:src/verifier/domains/contracts/role_lifecycle.py:recheck_role_lifecycle_certificate',
      'file:src/verifier/domains/role.py',
      'python:src/verifier/domains/role.py:<module>',
      'python:src/verifier/domains/role.py:_names',
      'python:src/verifier/domains/role.py:_facets',
      'python:src/verifier/domains/role.py:evaluate',
      'python-binding:src/verifier/domains/contracts/role_closure.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/role_closure.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/role_closure.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/role_closure.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/role_closure.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/role_closure.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/role_closure.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/role_closure.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/role_closure.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/role_closure.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/role_closure.py:SCOPE',
      'python-export:src/verifier/domains/contracts/role_closure.py:SCOPE',
      'python-export:src/verifier/domains/contracts/role_closure.py:RoleClosureDescriptor',
      'python-export:src/verifier/domains/contracts/role_closure.py:RoleClosureError',
      'python-export:src/verifier/domains/contracts/role_closure.py:RoleClosureUnavailable',
      'python-export:src/verifier/domains/contracts/role_closure.py:registration',
      'python-export:src/verifier/domains/contracts/role_closure.py:mechanism_digest',
      'python-export:src/verifier/domains/contracts/role_closure.py:role_closure_policy',
      'python-export:src/verifier/domains/contracts/role_closure.py:role_closure_request',
      'python-export:src/verifier/domains/contracts/role_closure.py:build_role_closure_certificate',
      'python-export:src/verifier/domains/contracts/role_closure.py:recheck_role_closure_certificate',
      'python-binding:src/verifier/domains/contracts/role_constraints.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/role_constraints.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/role_constraints.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/role_constraints.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/role_constraints.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/role_constraints.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/role_constraints.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/role_constraints.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/role_constraints.py:MATRIX_VERSION',
      'python-export:src/verifier/domains/contracts/role_constraints.py:MATRIX_VERSION',
      'python-binding:src/verifier/domains/contracts/role_constraints.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/role_constraints.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/role_constraints.py:SCOPE',
      'python-export:src/verifier/domains/contracts/role_constraints.py:SCOPE',
      'python-export:src/verifier/domains/contracts/role_constraints.py:RoleConstraintsDescriptor',
      'python-export:src/verifier/domains/contracts/role_constraints.py:RoleConstraintsError',
      'python-export:src/verifier/domains/contracts/role_constraints.py:RoleConstraintsUnavailable',
      'python-export:src/verifier/domains/contracts/role_constraints.py:registration',
      'python-export:src/verifier/domains/contracts/role_constraints.py:mechanism_digest',
      'python-export:src/verifier/domains/contracts/role_constraints.py:role_constraints_policy',
      'python-export:src/verifier/domains/contracts/role_constraints.py:role_constraints_request',
      'python-export:src/verifier/domains/contracts/role_constraints.py:build_role_constraints_certificate',
      'python-export:src/verifier/domains/contracts/role_constraints.py:recheck_role_constraints_certificate',
      'python-binding:src/verifier/domains/contracts/role_lifecycle.py:SEMANTIC_VERSION',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:SEMANTIC_VERSION',
      'python-binding:src/verifier/domains/contracts/role_lifecycle.py:COORDINATE',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:COORDINATE',
      'python-binding:src/verifier/domains/contracts/role_lifecycle.py:CERTIFICATE_VERSION',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:CERTIFICATE_VERSION',
      'python-binding:src/verifier/domains/contracts/role_lifecycle.py:EVIDENCE_VERSION',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:EVIDENCE_VERSION',
      'python-binding:src/verifier/domains/contracts/role_lifecycle.py:PROTOCOL_VERSION',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:PROTOCOL_VERSION',
      'python-binding:src/verifier/domains/contracts/role_lifecycle.py:PROPOSITION_DIGEST',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:PROPOSITION_DIGEST',
      'python-binding:src/verifier/domains/contracts/role_lifecycle.py:SCOPE',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:SCOPE',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:RoleLifecycleDescriptor',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:RoleLifecycleError',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:RoleLifecycleUnavailable',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:registration',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:mechanism_digest',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:role_lifecycle_policy',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:role_lifecycle_request',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:build_role_lifecycle_certificate',
      'python-export:src/verifier/domains/contracts/role_lifecycle.py:recheck_role_lifecycle_certificate')),
    ('vstd-environment', ('file:src/verifier/domains/contracts/env_checks.py', 'python:src/verifier/domains/contracts/env_checks.py:<module>', 'python:src/verifier/domains/contracts/env_checks.py:_check', 'python:src/verifier/domains/contracts/env_checks.py:scope', 'python:src/verifier/domains/contracts/env_checks.py:registration', 'python:src/verifier/domains/contracts/env_checks.py:proposition_digest', 'python:src/verifier/domains/contracts/env_checks.py:EnvDescriptor', 'python:src/verifier/domains/contracts/env_checks.py:EnvDescriptor.CERTIFICATE_VERSION', 'python:src/verifier/domains/contracts/env_checks.py:EnvDescriptor.PROPOSITION_DIGEST', 'python:src/verifier/domains/contracts/env_checks.py:EnvChecksError', 'python:src/verifier/domains/contracts/env_checks.py:_record', 'python:src/verifier/domains/contracts/env_checks.py:_hash', 'python:src/verifier/domains/contracts/env_checks.py:mechanism_digest', 'python:src/verifier/domains/contracts/env_checks.py:_policy', 'python:src/verifier/domains/contracts/env_checks.py:env_checks_policy', 'python:src/verifier/domains/contracts/env_checks.py:_limits', 'python:src/verifier/domains/contracts/env_checks.py:_request', 'python:src/verifier/domains/contracts/env_checks.py:env_checks_request', 'python:src/verifier/domains/contracts/env_checks.py:_evaluate', 'python:src/verifier/domains/contracts/env_checks.py:_parameters', 'python:src/verifier/domains/contracts/env_checks.py:_EnvChecksMechanism', 'python:src/verifier/domains/contracts/env_checks.py:_EnvChecksMechanism.__init__', 'python:src/verifier/domains/contracts/env_checks.py:_EnvChecksMechanism.evaluate', 'python:src/verifier/domains/contracts/env_checks.py:_build', 'python:src/verifier/domains/contracts/env_checks.py:build_env_checks_certificate', 'python:src/verifier/domains/contracts/env_checks.py:recheck_env_checks_certificate', 'file:src/verifier/domains/contracts/env_checks_projection.py', 'python:src/verifier/domains/contracts/env_checks_projection.py:<module>', 'python:src/verifier/domains/contracts/env_checks_projection.py:EnvChecksProjectionRefusal', 'python:src/verifier/domains/contracts/env_checks_projection.py:_text_digest', 'python:src/verifier/domains/contracts/env_checks_projection.py:installed_source_bindings', 'python:src/verifier/domains/contracts/env_checks_projection.py:accepted_projection', 'python:src/verifier/domains/contracts/env_checks_projection.py:project_registration', 'python:src/verifier/domains/contracts/env_checks_projection.py:bounded_accounting', 'file:src/verifier/domains/contracts/env_configuration_surface.py', 'python:src/verifier/domains/contracts/env_configuration_surface.py:<module>', 'python:src/verifier/domains/contracts/env_configuration_surface.py:EnvConfigurationSurfaceError', 'python:src/verifier/domains/contracts/env_configuration_surface.py:registration', 'python:src/verifier/domains/contracts/env_configuration_surface.py:EnvConfigurationSurfaceDescriptor', 'python:src/verifier/domains/contracts/env_configuration_surface.py:mechanism_digest', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_policy', 'python:src/verifier/domains/contracts/env_configuration_surface.py:env_configuration_surface_policy', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_name', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_plain_json', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_bounds', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_domain', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_surface', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_same_json', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_matches', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_child_selection', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_request', 'python:src/verifier/domains/contracts/env_configuration_surface.py:env_configuration_surface_request', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_parameters', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_child_bytes', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_child_evidence', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_evaluate', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_EnvConfigurationSurfaceMechanism', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_EnvConfigurationSurfaceMechanism.__init__', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_EnvConfigurationSurfaceMechanism.evaluate', 'python:src/verifier/domains/contracts/env_configuration_surface.py:_build', 'python:src/verifier/domains/contracts/env_configuration_surface.py:build_env_configuration_surface_certificate', 'python:src/verifier/domains/contracts/env_configuration_surface.py:recheck_env_configuration_surface_certificate', 'file:src/verifier/domains/contracts/env_executable.py', 'python:src/verifier/domains/contracts/env_executable.py:<module>', 'python:src/verifier/domains/contracts/env_executable.py:EnvExecutableError', 'python:src/verifier/domains/contracts/env_executable.py:registration', 'python:src/verifier/domains/contracts/env_executable.py:EnvExecutableDescriptor', 'python:src/verifier/domains/contracts/env_executable.py:mechanism_digest', 'python:src/verifier/domains/contracts/env_executable.py:_policy', 'python:src/verifier/domains/contracts/env_executable.py:env_executable_policy', 'python:src/verifier/domains/contracts/env_executable.py:_logical_path', 'python:src/verifier/domains/contracts/env_executable.py:_version', 'python:src/verifier/domains/contracts/env_executable.py:_child_selection', 'python:src/verifier/domains/contracts/env_executable.py:_request', 'python:src/verifier/domains/contracts/env_executable.py:env_executable_request', 'python:src/verifier/domains/contracts/env_executable.py:_parameters', 'python:src/verifier/domains/contracts/env_executable.py:_child_bytes', 'python:src/verifier/domains/contracts/env_executable.py:_child_evidence', 'python:src/verifier/domains/contracts/env_executable.py:_evaluate', 'python:src/verifier/domains/contracts/env_executable.py:_EnvExecutableMechanism', 'python:src/verifier/domains/contracts/env_executable.py:_EnvExecutableMechanism.__init__', 'python:src/verifier/domains/contracts/env_executable.py:_EnvExecutableMechanism.evaluate', 'python:src/verifier/domains/contracts/env_executable.py:_build', 'python:src/verifier/domains/contracts/env_executable.py:build_env_executable_certificate', 'python:src/verifier/domains/contracts/env_executable.py:recheck_env_executable_certificate', 'file:src/verifier/domains/contracts/env_pin_closure.py', 'python:src/verifier/domains/contracts/env_pin_closure.py:<module>', 'python:src/verifier/domains/contracts/env_pin_closure.py:EnvPinClosureError', 'python:src/verifier/domains/contracts/env_pin_closure.py:registration', 'python:src/verifier/domains/contracts/env_pin_closure.py:EnvPinClosureDescriptor', 'python:src/verifier/domains/contracts/env_pin_closure.py:mechanism_digest', 'python:src/verifier/domains/contracts/env_pin_closure.py:_policy', 'python:src/verifier/domains/contracts/env_pin_closure.py:env_pin_closure_policy', 'python:src/verifier/domains/contracts/env_pin_closure.py:_name', 'python:src/verifier/domains/contracts/env_pin_closure.py:_pins', 'python:src/verifier/domains/contracts/env_pin_closure.py:_required', 'python:src/verifier/domains/contracts/env_pin_closure.py:_child_selection', 'python:src/verifier/domains/contracts/env_pin_closure.py:_request', 'python:src/verifier/domains/contracts/env_pin_closure.py:env_pin_closure_request', 'python:src/verifier/domains/contracts/env_pin_closure.py:_parameters', 'python:src/verifier/domains/contracts/env_pin_closure.py:_child_bytes', 'python:src/verifier/domains/contracts/env_pin_closure.py:_child_evidence', 'python:src/verifier/domains/contracts/env_pin_closure.py:_evaluate', 'python:src/verifier/domains/contracts/env_pin_closure.py:_EnvPinClosureMechanism', 'python:src/verifier/domains/contracts/env_pin_closure.py:_EnvPinClosureMechanism.__init__', 'python:src/verifier/domains/contracts/env_pin_closure.py:_EnvPinClosureMechanism.evaluate', 'python:src/verifier/domains/contracts/env_pin_closure.py:_build', 'python:src/verifier/domains/contracts/env_pin_closure.py:build_env_pin_closure_certificate', 'python:src/verifier/domains/contracts/env_pin_closure.py:recheck_env_pin_closure_certificate', 'file:src/verifier/domains/env.py', 'python:src/verifier/domains/env.py:<module>', 'python:src/verifier/domains/env.py:collect_configuration', 'python:src/verifier/domains/env.py:evaluate', 'python-binding:src/verifier/domains/contracts/env_checks.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/env_checks.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/env_checks.py:CHECKS', 'python-export:src/verifier/domains/contracts/env_checks.py:CHECKS', 'python-binding:src/verifier/domains/contracts/env_checks.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/env_checks.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/env_checks.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/env_checks.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/env_checks.py:registration', 'python-export:src/verifier/domains/contracts/env_checks.py:scope', 'python-export:src/verifier/domains/contracts/env_checks.py:EnvDescriptor', 'python-export:src/verifier/domains/contracts/env_checks.py:EnvChecksError', 'python-export:src/verifier/domains/contracts/env_checks.py:env_checks_policy', 'python-export:src/verifier/domains/contracts/env_checks.py:env_checks_request', 'python-export:src/verifier/domains/contracts/env_checks.py:build_env_checks_certificate', 'python-export:src/verifier/domains/contracts/env_checks.py:recheck_env_checks_certificate', 'python-binding:src/verifier/domains/contracts/env_configuration_surface.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/env_configuration_surface.py:COORDINATE', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:COORDINATE', 'python-binding:src/verifier/domains/contracts/env_configuration_surface.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/env_configuration_surface.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:EVIDENCE_VERSION', 'python-binding:src/verifier/domains/contracts/env_configuration_surface.py:SCOPE', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:SCOPE', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:EnvConfigurationSurfaceDescriptor', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:EnvConfigurationSurfaceError', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:registration', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:mechanism_digest', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:env_configuration_surface_policy', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:env_configuration_surface_request', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:build_env_configuration_surface_certificate', 'python-export:src/verifier/domains/contracts/env_configuration_surface.py:recheck_env_configuration_surface_certificate', 'python-binding:src/verifier/domains/contracts/env_executable.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/env_executable.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/env_executable.py:COORDINATE', 'python-export:src/verifier/domains/contracts/env_executable.py:COORDINATE', 'python-binding:src/verifier/domains/contracts/env_executable.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/env_executable.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/env_executable.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/env_executable.py:EVIDENCE_VERSION', 'python-binding:src/verifier/domains/contracts/env_executable.py:SCOPE', 'python-export:src/verifier/domains/contracts/env_executable.py:SCOPE', 'python-export:src/verifier/domains/contracts/env_executable.py:EnvExecutableDescriptor', 'python-export:src/verifier/domains/contracts/env_executable.py:EnvExecutableError', 'python-export:src/verifier/domains/contracts/env_executable.py:registration', 'python-export:src/verifier/domains/contracts/env_executable.py:mechanism_digest', 'python-export:src/verifier/domains/contracts/env_executable.py:env_executable_policy', 'python-export:src/verifier/domains/contracts/env_executable.py:env_executable_request', 'python-export:src/verifier/domains/contracts/env_executable.py:build_env_executable_certificate', 'python-export:src/verifier/domains/contracts/env_executable.py:recheck_env_executable_certificate', 'python-binding:src/verifier/domains/contracts/env_pin_closure.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/env_pin_closure.py:COORDINATE', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:COORDINATE', 'python-binding:src/verifier/domains/contracts/env_pin_closure.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/env_pin_closure.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:EVIDENCE_VERSION', 'python-binding:src/verifier/domains/contracts/env_pin_closure.py:SCOPE', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:SCOPE', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:EnvPinClosureDescriptor', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:EnvPinClosureError', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:registration', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:mechanism_digest', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:env_pin_closure_policy', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:env_pin_closure_request', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:build_env_pin_closure_certificate', 'python-export:src/verifier/domains/contracts/env_pin_closure.py:recheck_env_pin_closure_certificate')),
    ('vstd-package-graph', ('file:src/verifier/domains/contracts/graph_closure.py', 'python:src/verifier/domains/contracts/graph_closure.py:<module>', 'python:src/verifier/domains/contracts/graph_closure.py:GraphClosureError', 'python:src/verifier/domains/contracts/graph_closure.py:registration', 'python:src/verifier/domains/contracts/graph_closure.py:GraphClosureDescriptor', 'python:src/verifier/domains/contracts/graph_closure.py:_record', 'python:src/verifier/domains/contracts/graph_closure.py:_digest', 'python:src/verifier/domains/contracts/graph_closure.py:mechanism_digest', 'python:src/verifier/domains/contracts/graph_closure.py:_policy', 'python:src/verifier/domains/contracts/graph_closure.py:graph_closure_policy', 'python:src/verifier/domains/contracts/graph_closure.py:_request', 'python:src/verifier/domains/contracts/graph_closure.py:graph_closure_request', 'python:src/verifier/domains/contracts/graph_closure.py:_decode_b64', 'python:src/verifier/domains/contracts/graph_closure.py:_parameters', 'python:src/verifier/domains/contracts/graph_closure.py:_child_graph', 'python:src/verifier/domains/contracts/graph_closure.py:_declared_rows', 'python:src/verifier/domains/contracts/graph_closure.py:_reachable', 'python:src/verifier/domains/contracts/graph_closure.py:_evaluate', 'python:src/verifier/domains/contracts/graph_closure.py:_GraphClosureMechanism', 'python:src/verifier/domains/contracts/graph_closure.py:_GraphClosureMechanism.__init__', 'python:src/verifier/domains/contracts/graph_closure.py:_GraphClosureMechanism.evaluate', 'python:src/verifier/domains/contracts/graph_closure.py:_build', 'python:src/verifier/domains/contracts/graph_closure.py:build_graph_closure_certificate', 'python:src/verifier/domains/contracts/graph_closure.py:recheck_graph_closure_certificate', 'file:src/verifier/domains/contracts/graph_lineage.py', 'python:src/verifier/domains/contracts/graph_lineage.py:<module>', 'python:src/verifier/domains/contracts/graph_lineage.py:GraphLineageError', 'python:src/verifier/domains/contracts/graph_lineage.py:registration', 'python:src/verifier/domains/contracts/graph_lineage.py:GraphLineageDescriptor', 'python:src/verifier/domains/contracts/graph_lineage.py:_record', 'python:src/verifier/domains/contracts/graph_lineage.py:_digest', 'python:src/verifier/domains/contracts/graph_lineage.py:_identifier', 'python:src/verifier/domains/contracts/graph_lineage.py:mechanism_digest', 'python:src/verifier/domains/contracts/graph_lineage.py:_policy', 'python:src/verifier/domains/contracts/graph_lineage.py:graph_lineage_policy', 'python:src/verifier/domains/contracts/graph_lineage.py:_child_selection', 'python:src/verifier/domains/contracts/graph_lineage.py:_request', 'python:src/verifier/domains/contracts/graph_lineage.py:graph_lineage_request', 'python:src/verifier/domains/contracts/graph_lineage.py:_child_status', 'python:src/verifier/domains/contracts/graph_lineage.py:_evaluate', 'python:src/verifier/domains/contracts/graph_lineage.py:_parameters', 'python:src/verifier/domains/contracts/graph_lineage.py:_GraphLineageMechanism', 'python:src/verifier/domains/contracts/graph_lineage.py:_GraphLineageMechanism.__init__', 'python:src/verifier/domains/contracts/graph_lineage.py:_GraphLineageMechanism.evaluate', 'python:src/verifier/domains/contracts/graph_lineage.py:_build', 'python:src/verifier/domains/contracts/graph_lineage.py:build_graph_lineage_certificate', 'python:src/verifier/domains/contracts/graph_lineage.py:recheck_graph_lineage_certificate', 'file:src/verifier/domains/contracts/graph_order.py', 'python:src/verifier/domains/contracts/graph_order.py:<module>', 'python:src/verifier/domains/contracts/graph_order.py:GraphOrderError', 'python:src/verifier/domains/contracts/graph_order.py:registration', 'python:src/verifier/domains/contracts/graph_order.py:GraphOrderDescriptor', 'python:src/verifier/domains/contracts/graph_order.py:_record', 'python:src/verifier/domains/contracts/graph_order.py:_digest', 'python:src/verifier/domains/contracts/graph_order.py:mechanism_digest', 'python:src/verifier/domains/contracts/graph_order.py:_policy', 'python:src/verifier/domains/contracts/graph_order.py:graph_order_policy', 'python:src/verifier/domains/contracts/graph_order.py:_request', 'python:src/verifier/domains/contracts/graph_order.py:graph_order_request', 'python:src/verifier/domains/contracts/graph_order.py:_decode_b64', 'python:src/verifier/domains/contracts/graph_order.py:_parameters', 'python:src/verifier/domains/contracts/graph_order.py:_child_graph', 'python:src/verifier/domains/contracts/graph_order.py:_declared_order', 'python:src/verifier/domains/contracts/graph_order.py:_least_order', 'python:src/verifier/domains/contracts/graph_order.py:_evaluate', 'python:src/verifier/domains/contracts/graph_order.py:_GraphOrderMechanism', 'python:src/verifier/domains/contracts/graph_order.py:_GraphOrderMechanism.__init__', 'python:src/verifier/domains/contracts/graph_order.py:_GraphOrderMechanism.evaluate', 'python:src/verifier/domains/contracts/graph_order.py:_build', 'python:src/verifier/domains/contracts/graph_order.py:build_graph_order_certificate', 'python:src/verifier/domains/contracts/graph_order.py:recheck_graph_order_certificate', 'file:src/verifier/domains/contracts/graph_statics.py', 'python:src/verifier/domains/contracts/graph_statics.py:<module>', 'python:src/verifier/domains/contracts/graph_statics.py:GraphStaticsError', 'python:src/verifier/domains/contracts/graph_statics.py:registration', 'python:src/verifier/domains/contracts/graph_statics.py:GraphStaticsDescriptor', 'python:src/verifier/domains/contracts/graph_statics.py:_record', 'python:src/verifier/domains/contracts/graph_statics.py:_hash', 'python:src/verifier/domains/contracts/graph_statics.py:mechanism_digest', 'python:src/verifier/domains/contracts/graph_statics.py:_policy', 'python:src/verifier/domains/contracts/graph_statics.py:graph_statics_policy', 'python:src/verifier/domains/contracts/graph_statics.py:_limits', 'python:src/verifier/domains/contracts/graph_statics.py:_request', 'python:src/verifier/domains/contracts/graph_statics.py:graph_statics_request', 'python:src/verifier/domains/contracts/graph_statics.py:_retained_graph', 'python:src/verifier/domains/contracts/graph_statics.py:_evaluate', 'python:src/verifier/domains/contracts/graph_statics.py:_parameters', 'python:src/verifier/domains/contracts/graph_statics.py:_GraphStaticsMechanism', 'python:src/verifier/domains/contracts/graph_statics.py:_GraphStaticsMechanism.__init__', 'python:src/verifier/domains/contracts/graph_statics.py:_GraphStaticsMechanism.evaluate', 'python:src/verifier/domains/contracts/graph_statics.py:_build', 'python:src/verifier/domains/contracts/graph_statics.py:build_graph_statics_certificate', 'python:src/verifier/domains/contracts/graph_statics.py:recheck_graph_statics_certificate', 'python-binding:src/verifier/domains/contracts/graph_closure.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/graph_closure.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/graph_closure.py:COORDINATE', 'python-export:src/verifier/domains/contracts/graph_closure.py:COORDINATE', 'python-binding:src/verifier/domains/contracts/graph_closure.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/graph_closure.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/graph_closure.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/graph_closure.py:EVIDENCE_VERSION', 'python-binding:src/verifier/domains/contracts/graph_closure.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/graph_closure.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/graph_closure.py:GraphClosureDescriptor', 'python-export:src/verifier/domains/contracts/graph_closure.py:GraphClosureError', 'python-export:src/verifier/domains/contracts/graph_closure.py:registration', 'python-export:src/verifier/domains/contracts/graph_closure.py:graph_closure_policy', 'python-export:src/verifier/domains/contracts/graph_closure.py:graph_closure_request', 'python-export:src/verifier/domains/contracts/graph_closure.py:build_graph_closure_certificate', 'python-export:src/verifier/domains/contracts/graph_closure.py:recheck_graph_closure_certificate', 'python-binding:src/verifier/domains/contracts/graph_lineage.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/graph_lineage.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/graph_lineage.py:COORDINATE', 'python-export:src/verifier/domains/contracts/graph_lineage.py:COORDINATE', 'python-binding:src/verifier/domains/contracts/graph_lineage.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/graph_lineage.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/graph_lineage.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/graph_lineage.py:EVIDENCE_VERSION', 'python-binding:src/verifier/domains/contracts/graph_lineage.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/graph_lineage.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/graph_lineage.py:GraphLineageDescriptor', 'python-export:src/verifier/domains/contracts/graph_lineage.py:GraphLineageError', 'python-export:src/verifier/domains/contracts/graph_lineage.py:registration', 'python-export:src/verifier/domains/contracts/graph_lineage.py:mechanism_digest', 'python-export:src/verifier/domains/contracts/graph_lineage.py:graph_lineage_policy', 'python-export:src/verifier/domains/contracts/graph_lineage.py:graph_lineage_request', 'python-export:src/verifier/domains/contracts/graph_lineage.py:build_graph_lineage_certificate', 'python-export:src/verifier/domains/contracts/graph_lineage.py:recheck_graph_lineage_certificate', 'python-binding:src/verifier/domains/contracts/graph_order.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/graph_order.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/graph_order.py:COORDINATE', 'python-export:src/verifier/domains/contracts/graph_order.py:COORDINATE', 'python-binding:src/verifier/domains/contracts/graph_order.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/graph_order.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/graph_order.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/graph_order.py:EVIDENCE_VERSION', 'python-binding:src/verifier/domains/contracts/graph_order.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/graph_order.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/graph_order.py:GraphOrderDescriptor', 'python-export:src/verifier/domains/contracts/graph_order.py:GraphOrderError', 'python-export:src/verifier/domains/contracts/graph_order.py:registration', 'python-export:src/verifier/domains/contracts/graph_order.py:graph_order_policy', 'python-export:src/verifier/domains/contracts/graph_order.py:graph_order_request', 'python-export:src/verifier/domains/contracts/graph_order.py:build_graph_order_certificate', 'python-export:src/verifier/domains/contracts/graph_order.py:recheck_graph_order_certificate', 'python-binding:src/verifier/domains/contracts/graph_statics.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/graph_statics.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/graph_statics.py:COORDINATE', 'python-export:src/verifier/domains/contracts/graph_statics.py:COORDINATE', 'python-binding:src/verifier/domains/contracts/graph_statics.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/graph_statics.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/graph_statics.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/graph_statics.py:EVIDENCE_VERSION', 'python-binding:src/verifier/domains/contracts/graph_statics.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/graph_statics.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/graph_statics.py:GraphStaticsDescriptor', 'python-export:src/verifier/domains/contracts/graph_statics.py:GraphStaticsError', 'python-export:src/verifier/domains/contracts/graph_statics.py:registration', 'python-export:src/verifier/domains/contracts/graph_statics.py:graph_statics_policy', 'python-export:src/verifier/domains/contracts/graph_statics.py:graph_statics_request', 'python-export:src/verifier/domains/contracts/graph_statics.py:build_graph_statics_certificate', 'python-export:src/verifier/domains/contracts/graph_statics.py:recheck_graph_statics_certificate')),
    ('vstd-harness', _HARNESS_REVIEWED_SURFACE_VECTOR),
)


SEMANTIC_OWNERSHIP_SPECS = tuple(
    sorted(
        (
            *REVIEWED_RETAINED_OWNER_SPECS,
            *_RUNTIME_ADMISSION_SPECS,
            *_RUNTIME_COMMAND_SPECS,
            *_RUNTIME_POLISH_SPECS,
            *_RUNTIME_SELF_POLISH_SPECS,
            *_RUNTIME_HARDWARE_CLI_SPECS,
            *_ADDED_KIND_BEHAVIORAL_SPECS,
            *_ASSET_TIER0_SPECS,
            *_ENFORCEMENT_COORDINATOR_SPECS,
            *DOMAIN_OWNERSHIP_SPECS,
            *EXPERIMENT_OWNERSHIP_SPECS,
            *HARDWARE_INTEROP_OWNERSHIP_SPECS,
            *PYTHON_APPS_OWNERSHIP_SPECS,
            *PUBLIC_CLI_OWNERSHIP_SPECS,
            *REPOSITORY_ASSET_OWNERSHIP_SPECS,
            *SCRIPT_EXAMPLE_OWNERSHIP_SPECS,
            *TEST_FIXTURE_OWNERSHIP_SPECS,
            *NORMATIVE_ASSET_OWNERSHIP_SPECS,
            _spec(
                "vstd-amd-live-sensor",
                "SENSOR",
                ("src/verifier/hardware/adapters/amd.py",),
                "Live AMD SMI/ROCm host discovery and normalization of observed accelerator state.",
                "Live vendor acquisition has calibration, freshness and failure questions that generic package ownership cannot express.",
                "Reads live host state but commands no device; identity, calibration and physical completeness remain unestablished.",
                "MEASUREMENT",
                root_role_decisions=(RootRoleDecision(kind='AGENT', status='APPLIES', reason='amd.py AmdAdapter is invoked directly by the local caller process and itself executes the fixed read-only amd-smi query subprocess, so the adapter process is the acting agent for this row.'),),
            ),
            _spec(
                "vstd-anchor-history-ledger",
                "LEDGER",
                ("src/verifier/hardware/anchors.py",),
                "In-memory and append-only JSONL continuity-anchor history with duplicate and fork rejection.",
                "Anchor ordering, authority and recovery semantics are authoritative-history concerns rather than generic object structure. Creating an anchor mutates memory and may append a JSONL record, with a material memory-before-file partial-failure boundary and duplicate retry rules.",
                "Local HMAC and file history establish neither external anchoring authority nor physical or financial effects.",
                "TRANSACTION",
            ),
            _spec(
                "vstd-artifact-control-lifecycle",
                "TRANSACTION",
                (
                    "src/verifier/artifact_control/__init__.py",
                    "src/verifier/artifact_control/artifact-control-1.schema.json",
                    "src/verifier/schemas/artifact-control-1.schema.json",
                ),
                "Local artifact freeze, seal and thaw lifecycle plus its duplicated wire schema.",
                "Lifecycle state changes have precondition, authority, ordering, duplicate and partial-failure questions that generic artifact ownership would hide.",
                "The local lifecycle does not establish artifact correctness, source freshness, external authority, durable anchoring, crash durability, physical effect or financial effect.",
                "PROTOCOL",
            ),
            _spec(
                "vstd-artifact-network-history",
                "LEDGER",
                (
                    "examples/artifact-network/build_specimen.py",
                    "src/verifier/interoperability/network.py",
                    "src/verifier/runtime/network_cli.py",
                ),
                "Content-addressed silo, publisher-head, key-continuity and directory history with transfer protocols.",
                "Persistent signed heads and continuity records need explicit history and replay semantics across network exchange. The source implements explicit authority-model and silo-composition admission rules over allowable actions, local additions, and closure evidence.",
                "Artifact transfer and local materialization are external effects; retained bytes prove neither correctness nor execution permission.",
                "POLICY",
                "PROTOCOL",
                "TRANSACTION",
            ),
            _spec(
                "vstd-network-fixture-corpus",
                "LEDGER",
                (
                    "scripts/build_artifact_network_fixture.py",
                    "scripts/build_artifact_network_negative_corpus.py",
                    "scripts/build_formation_corpus.py",
                    "scripts/build_formation_receipt_corpus.py",
                    "scripts/build_proposition_transfer_fixture.py",
                    "scripts/build_silo_composition_fixture.py",
                ),
                "Canonical signed-head, silo-history, transfer, composition, formation, receipt and rejection fixture generation.",
                "The generated history and exchange corpus needs explicit ordering, duplicate, correction, replay and publication semantics instead of generic script ownership.",
                "These are synthetic reference fixtures with fixed keys; writes are not atomic or durable and outputs establish no identity, authority, deployment, asset backing, market operation or financial effect.",
                "PROTOCOL",
                "TRANSACTION",
            ),
            _spec(
                "vstd-assurance-event-ledger",
                "LEDGER",
                ("src/verifier/data/assurance.py",),
                "Append-only assurance events, conflicts, applicability decisions and challenge projections.",
                "Assurance conclusions depend on authoritative event ordering and retained conflicts that generic DATA ownership would conceal. Its record methods mutate the retained prefix, and grouped guilt recording explicitly stages related evidence to avoid partial ledger commit while detecting exporter-induced graph mutation before the group append.",
                "This records assurance state only; it is not an asset ledger and creates no monetary claim or backing.",
                "TRANSACTION",
            ),
            _spec(
                "vstd-challenge-record-ledger",
                "LEDGER",
                ("src/verifier/layer4/challenge.py",),
                "Append-only challenge, adjudication and claim-status record history.",
                "Final adjudication and retained challenges require explicit duplicate, correction and replay treatment. Admissibility, exact exclusions, terminal outcome interpretation, and most-degraded status projection are explicit local decision rules. Filing and final adjudication are validated local state mutations with duplicate, abort, commit, finality, and retry semantics.",
                "Challenge records establish no financial balance, asset custody or external enforcement by themselves.",
                "POLICY",
                "TRANSACTION",
            ),
            _spec(
                "vstd-claim-garden-lifecycle",
                "PROTOCOL",
                ("src/verifier/interoperability/claim_garden.py",),
                "Compound Claim Garden publisher registration, object upload, push finalization and claim-publication transport.",
                "Authenticated multi-step remote exchanges have ordering, retry, partial-failure and finality semantics absent from generic ownership.",
                "Path-level ownership cannot split the co-resident phases. Submission ends in bounded remote states and does not establish publication, moderation, real-money transfer or FINBOT responsibility.",
                "TRANSACTION",
            ),
            _spec(
                "vstd-consent-policy",
                "POLICY",
                ("src/verifier/consent/engine.py", "src/verifier/consent/public.py"),
                "Trusted-caller consent policy evaluation with separate shared-key and public-key authority variants.",
                "Consent scope, precedence, revocation and authority must remain distinct from a submitted artifact's own declarations.",
                "Cryptographic statements do not prove voluntary human consent, legal authority or enforcement outside the named evaluators.",
            ),
            _spec(
                "vstd-component-package-storage",
                "DATA",
                (
                    "src/verifier/interoperability/storage.py",
                    "src/verifier/schemas/verifier-component-package-1.schema.json",
                    "src/verifier/schemas/verifier-component-package-2.schema.json",
                ),
                "Exclusive-create local component-package persistence and the admitted package record schemas.",
                "Publishing selected package bytes changes local storage and therefore needs explicit authorization, duplicate, partial-write and retry treatment.",
                "Local persistence proves neither publisher or license authority nor package execution, crash durability, external witnessing, custody, physical effect or financial effect.",
                "TRANSACTION",
            ),
            _spec(
                "vstd-core-mechanism-executor",
                "VERIFIER",
                (
                    "src/verifier/core/artifact_delegation.py",
                    "src/verifier/core/certification_mechanisms.py",
                    "src/verifier/core/depth.py",
                    "src/verifier/core/evidence.py",
                    "src/verifier/core/grounded_certification.py",
                    "src/verifier/core/profile_obligations.py",
                    "src/verifier/core/translation.py",
                    "src/verifier/core/witness.py",
                ),
                "Core VERIFIER policy selection and execution of caller-registered in-process checking mechanisms.",
                "Admitted mechanism callbacks have authority, selection, limits and failure behavior that cannot remain implicit in generic VERIFIER ownership; callback replay does not itself establish an owned command-to-effect endpoint.",
                "Trusted in-process callback execution is not a sandbox. A returned result proves neither absence of side effects nor external correctness; physical or financial endpoints separately accumulate ROBOT or FINBOT and every other applicable role.",
                "POLICY",
                "TRANSACTION",
            ),
            _spec(
                "vstd-core-pure-verifier",
                "VERIFIER",
                (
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
                ),
                "Pure core VERIFIER records, canonicalization, geometry, comparison, grounding and refutation helpers.",
                "These exact modules must be separated from core process launch, callback execution, provenance acquisition and receipt publication before the added consequence roles can be honestly refuted.",
                "These modules include local value construction and checking. The platform comparator reads supplied receipt paths and may invoke caller-defined iteration and path-conversion methods. The ownership declaration does not establish hook effects.",
            ),
            _spec(
                "vstd-core-provenance-sensor",
                "SENSOR",
                ("src/verifier/core/provenance.py",),
                "Host, repository and selected-file provenance acquisition with a bounded Git request/response boundary.",
                "Direct environment and Git acquisition has source, units, timing, missingness, drift, protocol and fault questions that static provenance declarations cannot answer.",
                "Observes host- and repository-visible software state only. Fixed read-only Git queries and the returned in-memory record create no coordinated durable effect or replay unit, so TRANSACTION does not apply. Git output and local clocks are trusted inputs, not hostile-host attestation, physical calibration, confinement or historical execution proof.",
                "MEASUREMENT",
                "PROTOCOL",
            ),
            _spec(
                "vstd-core-receipt-transaction",
                "TRANSACTION",
                ("src/verifier/core/receipt.py",),
                "Local multi-file receipt and payload publication to a caller-selected directory.",
                "Directory creation and sequential truncating writes present overwrite, partial-failure, authorization, and recovery questions that generic VERIFIER ownership would hide.",
                "The publication is not atomic across files, crash-durable, externally witnessed or proof that the represented verification occurred; it has no physical or real-money endpoint.",
            ),
            _spec(
                "vstd-core-self-polish-assessor",
                "VERIFIER",
                ("src/verifier/runtime/polish_requirements.py",),
                "Source-bound core self-polish assessment that prepares compiler and native-replay inputs and issues one bounded gate result.",
                "Acquisition, selected checker execution, retained observations and gate policy are consequential mechanisms that cannot remain hidden in a broad VERIFIER catch-all.",
                "The assessment is not a sandbox, external witness, whole-package polish result, publication authorization, physical endpoint or real-money decision.",
                "ACTUATOR",
                "MEASUREMENT",
                "POLICY",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-controlled-emission-controller",
                "CONTROLLER",
                ("src/verifier/corrigibility/controlled_operation.py",),
                "Cooperative stop-latched admission controller around consequential local callbacks.",
                "Callback admission, concurrent stop, duplicate invocation and completion states require explicit control and transaction boundaries.",
                "Callback submission is not proof of downstream effect. Only cooperating in-process calls are controlled; actual physical or financial endpoints accumulate ROBOT or FINBOT and their other applicable roles.",
                "POLICY",
                "TRANSACTION",
            ),
            _spec(
                "vstd-dataset-provenance-policy",
                "POLICY",
                (
                    "src/verifier/data/policy.py",
                    "src/verifier/runtime/provenance_policy_execution.py",
                    "src/verifier/runtime/provenance_policy_worker.py",
                ),
                "Formal SAT-backed policy decisions over dataset and computational provenance graphs.",
                "Provenance acceptance needs explicit rule grounding and decision correspondence rather than an undifferentiated DATA label.",
                "A checked decision is not proof that every producer or consumer enforced the selected policy.",
            ),
            _spec(
                "vstd-deriver-process-exchange",
                "PROTOCOL",
                ("src/verifier/interoperability/deriver_self_status.py",),
                "Bounded DERIVER child-process request, timeout, termination, output capture and deterministic response replay.",
                "A process exchange has participant, envelope, observation, deadline, failure and replay semantics that generic interoperability ownership would conceal.",
                "Process control and captured output do not establish sandboxing, child purity, descendant confinement, semantic correctness, physical effect or financial effect.",
                "ACTUATOR",
                "CONTROLLER",
                "MEASUREMENT",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-digest-validation-policy",
                "POLICY",
                (
                    "examples/selected_validation/demo.py",
                    "src/verifier/interoperability/validation_loop.py",
                ),
                "Host-selected bounded validation-loop targets, authorization and ordered execution control.",
                "A loop's target set, bounds and allowed execution mechanism are policy choices with control and message-order consequences.",
                "Digest equality and exhausted declared targets do not establish semantic correctness, geometry closure or sandboxing.",
                "CONTROLLER",
                "PROTOCOL",
            ),
            _spec(
                "vstd-firmware-emulator-accounting",
                "LEDGER",
                ("src/verifier/hardware/emulator.py",),
                "Virtual accelerator command, simulated effect and append-only firmware-accounting state machine.",
                "The emulator combines authoritative accounting with command-to-effect control, so generic HARDWARE ownership loses necessary ledger and actuation questions. Caller, emulator, anchor provider, and verifier participate in an ordered boot/challenge/attestation/execution/accounting state machine. Its commands mutate multi-part in-memory state and sometimes an anchor provider, requiring explicit precondition, commit, partial-failure, retry, and replay boundaries.",
                "Software simulation only: no physical actuator, live sensor, tamper-resistance, ROBOT, confinement or real-money claim is made.",
                "ACTUATOR",
                "CONTROLLER",
                "PROTOCOL",
                "TRANSACTION",
            ),
            _spec(
                "vstd-finite-record-issuance",
                "TRANSACTION",
                ("src/verifier/runtime/finite_record_issuance.py",),
                "Exact finite OBJECT record precommit, one local atomic issuance commit, signed postcommit finalization and independent replay.",
                "Issuance changes the selected invocation ledger and crosses staged request, assessment, commit, signed-status and replay states whose authority, ordering, partial failure and recovery cannot remain generic VERIFIER behavior.",
                "The route issues only the named finite OBJECT record and keeps full-application polish UNKNOWN. It performs no transport, publication, human acceptance, physical actuation or real-money decision.",
                "LEDGER",
                "POLICY",
                "PROTOCOL",
            ),
            _spec(
                "vstd-gate-pipeline-controller",
                "CONTROLLER",
                (
                    "src/verifier/runtime/gate_pipeline.py",
                    "src/verifier/runtime/prdel_evidence.py",
                    "src/verifier/runtime/quality_checks.py",
                    "src/verifier/runtime/secret_gate.py",
                    "src/verifier/runtime/self_polish_evidence.py",
                ),
                "Manifest-directed dependency pipeline that launches bounded commands and retains an aggregate receipt.",
                "Command ordering, deadlines, abort behavior and receipt finality are control and transaction concerns, not generic functions.",
                "Process-command submission is not proof of downstream effect or a sandbox; actual physical or financial endpoints accumulate ROBOT or FINBOT and their other applicable roles.",
                "MEASUREMENT",
                "POLICY",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-gated-publication",
                "PROTOCOL",
                ("src/verifier/interoperability/gated_publish.py",),
                "Gate-bound preparation, account preflight and one-shot remote submission for private human review.",
                "Credentialed submission, quota accounting, deduplication and remote final states require explicit protocol and transaction treatment.",
                "Preparation sends nothing; submission retains remote state but does not establish public release, review outcome, payment, or financial authority.",
                "TRANSACTION",
            ),
            _spec(
                "vstd-governance-policy",
                "POLICY",
                ("src/verifier/governance/__init__.py",),
                "Governance rule, principal, signature and status-root evaluation under trusted caller selection.",
                "Rule precedence, authority roles, effective intervals and enforcement decisions must be reviewable as a policy mechanism.",
                "Configured signatures establish bounded statements, not personhood, legal authority or enforcement outside the evaluator.",
            ),
            _spec(
                "vstd-hardware-receipt-publication",
                "RECEIPT",
                ("src/verifier/hardware/receipt.py",),
                "Local hardware-receipt serialization and caller-selected file publication.",
                "A receipt write has authority, target, replacement, partial-failure and replay questions distinct from the receipt's represented hardware claim.",
                "The truncating local write is not atomic, exclusive, fsync-durable, externally witnessed, retained history, physical observation, custody proof or financial finality.",
                "TRANSACTION",
                operands=(
                    ("hardware", ("vstd-hardware",)),
                    ("subject", ("vstd-hardware",)),
                ),
            ),
            _spec(
                "vstd-hardware-resource-accounting",
                "MEASUREMENT",
                ("src/verifier/hardware/fleet.py",),
                "Pure aggregation of caller-supplied hardware-resource records into fleet capacity and policy checks.",
                "Quantities, units, asset identity and admission rules must be explicit even when computation is performed only over supplied records.",
                "This module acquires no live phenomenon and establishes no calibration, freshness, ledger history, issuance, custody, encumbrance, physical actuation or actual asset backing.",
                "ASSET",
                "POLICY",
            ),
            _spec(
                "vstd-javascript-parser-protocol",
                "PROTOCOL",
                (
                    "src/verifier/runtime/namespace_javascript.py",
                    "src/verifier/runtime/namespace_javascript_worker.py",
                ),
                "Parent-launched isolated-worker JavaScript syntax-census request and response protocol.",
                "The parent submits a fixed child-process command, while parser byte pins, source identity and response ordering must agree across that process boundary.",
                "The fixed parser-child launch is not an owned command-to-effect endpoint. Static parsing never imports or executes subject code and does not prove subject reachability or downstream effects.",
            ),
            _spec(
                "vstd-invocation-ledger",
                "LEDGER",
                (
                    "src/verifier/runtime/local_ledger_control_checks.py",
                    "src/verifier/runtime/local_ledger_controls.py",
                    "src/verifier/runtime/local_ledger_execution.py",
                    "src/verifier/runtime/local_ledger_history.py",
                    "src/verifier/runtime/local_ledger_worker.py",
                    "src/verifier/runtime/polish_invocation_ledger.py",
                ),
                "Host-selected local invocation-consumption ledger, bounded SQLite control experiments and fixed parent/worker execution adapter.",
                "The same source owns authoritative local consumption history, transaction guards, admission policy and a versioned parent/worker JSON exchange, so those consequential roles must accumulate on one exact owner.",
                "One host-provisioned nonmonetary local SQLite ledger and fresh temporary worker experiments only; no actor authentication, external authority, delivery proof, automatic retry, liveness guarantee, distributed or financial accounting, public history, or global finality.",
                "POLICY",
                "PROTOCOL",
                "TRANSACTION",
            ),
            _spec(
                "vstd-logit-constraint-controller",
                "CONTROLLER",
                (
                    "src/verifier/constraints/__init__.py",
                    "src/verifier/constraints/kernel.py",
                    "src/verifier/constraints/llguidance_backend.py",
                    "src/verifier/constraints/postvalidate.py",
                    "src/verifier/constraints/torch_mask.py",
                ),
                "In-process logit-mask constraint loop with backend exchange, selected policy, observations and postvalidation.",
                "Constraint application changes admitted token choices and uses feedback across a backend boundary, so control, observation, actuation and protocol roles must remain visible.",
                "The loop does not prove model truth, safety, sandboxing, complete policy enforcement, physical actuation, ROBOT status or real-money authority.",
                "ACTUATOR",
                "MEASUREMENT",
                "POLICY",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-native-gate-suite",
                "VERIFIER",
                (
                    "src/verifier/runtime/gate.py",
                    "src/verifier/runtime/gates.py",
                    "src/verifier/runtime/manifest_gate.py",
                ),
                "Native source, boundary, receipt and manifest-gate assessment and dispatch suite.",
                "Gate dispatch invokes selected checks, acquires current source and process results, and applies admission policy; those observation and decision roles cannot remain implicit in generic VERIFIER ownership. Dispatch does not transfer a downstream worker's ACTUATOR role.",
                "A bounded gate result is not sandboxing, external attestation, whole-package conformance, publication authorization, physical control or financial authority.",
                "MEASUREMENT",
                "POLICY",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-nvidia-live-sensor",
                "SENSOR",
                ("src/verifier/hardware/adapters/nvidia.py",),
                "Live NVML/nvidia-smi host discovery and normalization of observed accelerator state.",
                "Live vendor acquisition has calibration, freshness and failure questions that generic package ownership cannot express.",
                "Reads live host state but commands no device; identity, calibration and physical completeness remain unestablished.",
                "MEASUREMENT",
                root_role_decisions=(RootRoleDecision(kind='AGENT', status='APPLIES', reason='nvidia.py NvidiaAdapter is invoked directly by the local caller process and itself executes the fixed read-only nvidia-smi query subprocess, so the adapter process is the acting agent for this row.'),),
            ),
            _spec(
                "vstd-openshell-environment",
                "ENV",
                (
                    "extensions/openshell/pyproject.toml",
                    "extensions/openshell/src/vstd_openshell/__init__.py",
                    "extensions/openshell/src/vstd_openshell/environment.py",
                    "extensions/openshell/src/vstd_openshell/live.py",
                ),
                "Optional OpenShell execution environment, gateway lifecycle, policy probes, exact-byte staging and ENV projection.",
                "An explicitly selected sandbox backend is an ENV whose remote command, observation, policy and cleanup boundaries must not remain hidden inside generic package ownership.",
                "Optional path only: the basic runner does not require OpenShell. Named probes and a successful subject process do not establish complete containment, corrigibility, availability, physical effects, financial effects or whole-object conformance.",
                "ACTUATOR",
                "CONTROLLER",
                "MEASUREMENT",
                "POLICY",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-package-worker-exchange",
                "PROTOCOL",
                (
                    "src/verifier/runtime/package_execution.py",
                    "src/verifier/runtime/package_checker_worker.py",
                    "src/verifier/runtime/package_execution_observation.py",
                    "src/verifier/runtime/worker_protocol_execution.py",
                    "src/verifier/runtime/worker_protocol_worker.py",
                    "src/verifier/profiles/packaging-current-owner-fixture-inputs-1.json",
                    "src/verifier/runtime/fixture_corpus_execution.py",
                    "src/verifier/runtime/fixture_recovery_host.py",
                    "src/verifier/runtime/fixture_recovery_inputs.py",
                    "src/verifier/runtime/fixture_recovery_journal.py",
                    "src/verifier/runtime/retained_request_execution.py",
                    "src/verifier/runtime/token_asset_execution.py",
                    "src/verifier/runtime/transaction_authority_execution.py",
                    "src/verifier/runtime/token_asset_worker.py",
                    "src/verifier/runtime/emulator_control_execution.py",
                    "src/verifier/runtime/emulator_control_worker.py",
                ),
                "Fixed parent/child package-mechanism selection, request, response and retained boundary observation.",
                "A subprocess exchange needs participant, envelope, source-pin, failure and replay semantics independent of the selected checker.",
                "Parent-interface acquisition observes return code and bounded stream bytes, counts, digests and completeness; it does not observe child internals, descendants, external effects or confinement.",
                "ACTUATOR",
                "MEASUREMENT",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-sim-resource-measurement",
                "MEASUREMENT",
                (
                    "src/verifier/runtime/resource_measurement_execution.py",
                    "src/verifier/runtime/resource_measurement_worker.py",
                ),
                "Source-bound fresh acquisition and independent checks for selected SIM transition CPU-time and traced-allocation observations.",
                "The shipped route directly acquires bounded software resource observations and exercises missingness and instrument-fault behavior, which generic VERIFIER ownership cannot express.",
                "Observations are CPython thread CPU nanoseconds and tracemalloc peak bytes for fixed selected SIM transitions only; no physical calibration, device accounting, whole-SIM fidelity, actuation, availability or confinement claim is made.",
                "SENSOR",
            ),
            _spec(
                "vstd-self-polish-case-materializer",
                "TRANSACTION",
                (
                    "scripts/build_self_polish_native_cases.py",
                    "scripts/build_self_polish_sim_case_patch.py",
                    "scripts/render_self_polish_native_case_module.py",
                ),
                "Trusted maintainer import, digest/capacity policy check and generated native-case module publication.",
                "The selected builder invokes local checkers and writes generated modules. Host qualification records the interpreter, platform and machine identity together with both output digests.",
                "This route is not a sandbox; target writes are direct and non-atomic with no exclusive lock, durability, rollback, installation, semantic-correctness or tier-PASS guarantee.",
                "ACTUATOR",
                "MEASUREMENT",
                "POLICY",
            ),
            _spec(
                "vstd-self-polish-full-candidate-capture",
                "CONTROLLER",
                ("scripts/build_self_polish_native_full_candidate.py",),
                "Current Git/source capture and orchestration of installed and prepared native replays into one 408-route candidate artifact.",
                "The script selects, launches, observes and aggregates multiple verification routes, requiring explicit controller, effect, observation, protocol, policy and transaction boundaries.",
                "This is local source/process observation and trusted replay, not a sandbox, containment proof, installed Tier 3-9 status, whole-tier or package conformance, release authority, physical effect or financial effect.",
                "ACTUATOR",
                "MEASUREMENT",
                "POLICY",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-self-polish-native-case-corpus",
                "POLICY",
                (
                    "scripts/build_self_polish_native_tier3_cases.py",
                    "scripts/build_self_polish_native_tier4_cases.py",
                    "scripts/build_self_polish_native_tier5_cases.py",
                    "scripts/build_self_polish_native_tier6_cases.py",
                    "scripts/build_self_polish_native_tier7_cases.py",
                    "scripts/build_self_polish_native_tier8_cases.py",
                    "scripts/build_self_polish_native_tier9_cases.py",
                    "scripts/fixtures/self_polish_native_tier4_seed.json",
                ),
                "Route-bound request, policy, evidence and negative/unknown specimen generation for self-polish Tiers 3 through 9.",
                "The corpus fixes reference-case policy. The Tier-3 builder can write its generated Python block and uses a declared machine literal in the selected model case.",
                "These are synthetic specimens plus one uncalibrated machine string, not hardware attestation, physical telemetry, execution provenance, whole-tier conformance, installation or release evidence.",
                "MEASUREMENT",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-software-diode-effect",
                "ACTUATOR",
                ("src/verifier/hardware/diode_emulator.py",),
                "Software BytesIO one-way transmission rehearsal with counters and sink observations.",
                "The emulated transmission changes a software sink and reports observed transfer state across a participant boundary, requiring explicit effect and observation semantics.",
                "This is not a physical diode, hardware isolation, hostile-process confinement, ROBOT endpoint, durable record or real-money transfer.",
                "MEASUREMENT",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-permission-slot-controller",
                "CONTROLLER",
                ("src/verifier/runtime/permission_slot.py",),
                "Revocable permission lifecycle and bounded append-only event trace admitting one registered invocation and one separately admitted successor.",
                "Grant verification, registration, cancellation, drain and callback-entry races require one explicit control lifecycle and authoritative local event sequence.",
                "Callback admission and submission are not proof of downstream effect. The trace is local in-memory history with an optional exact external anchor, not effect replay, durable global history or financial accounting; actual physical or financial endpoints accumulate ROBOT or FINBOT and their other applicable roles.",
                "LEDGER",
                "POLICY",
                "PROTOCOL",
                "TRANSACTION",
            ),
            _spec(
                "vstd-polish-workflow-transaction",
                "TRANSACTION",
                (
                    "src/verifier/runtime/polish_prepare.py",
                    "src/verifier/runtime/polish_workflow.py",
                    "src/verifier/runtime/polish_workflow_cli.py",
                    "src/verifier/runtime/polish_workflow_replay.py",
                ),
                "Policy-selected multi-stage preparation, hash-chained append-only local journal, retained recovery and compare-before-apply workflow.",
                "Multi-file apply, abort and recovery behavior plus its authoritative local chronology cannot be represented honestly as a generic package helper.",
                "The unwitnessed local journal is not external authoritative execution or financial accounting. The workflow is preparation-only, is not atomic across files, and establishes no polish tier, publication or exclusive filesystem ownership.",
                "CONTROLLER",
                "LEDGER",
                "POLICY",
                "PROTOCOL",
            ),
            _spec(
                "vstd-privacy-emission-policy",
                "POLICY",
                (
                    "src/verifier/controlled_emission.py",
                    "src/verifier/privacy/__init__.py",
                    "src/verifier/privacy/adapters.py",
                    "src/verifier/privacy/composition.py",
                    "src/verifier/privacy/current_certificate_emission.py",
                    "src/verifier/privacy/engine.py",
                    "src/verifier/privacy/independence.py",
                    "src/verifier/privacy/models.py",
                ),
                "Controlled privacy-emission policy and in-memory differential-privacy budget accounting.",
                "Emission rules and mutable privacy-budget consumption require explicit precedence, authorization, accounting, duplicate and correction semantics.",
                "The accounting is in-memory, non-durable and non-concurrent; these paths execute no caller callback or external transmission and prove no downstream recipient behavior.",
                "LEDGER",
                "TRANSACTION",
            ),
            _spec(
                "vstd-repository-admission-reconciler",
                "VERIFIER",
                (
                    "src/verifier/runtime/namespace_admission.py",
                    "src/verifier/runtime/namespace_reconcile.mjs",
                    "src/verifier/runtime/package_admission.py",
                    "src/verifier/runtime/tier_zero_reconcile.mjs",
                ),
                "Cross-language repository-admission template, source census, manifest reconciliation and Tier-0 package assessment.",
                "Admission launches the selected reconciler, observes current source and applies fail-closed namespace policy, so its process, observation and decision boundaries must be explicit. Fixed process launch is not an owned command-to-effect endpoint.",
                "Repository admission establishes only the bounded selected manifest and source coordinate; it is not later-tier conformance, sandboxing, release, publication, physical control or financial authority.",
                "MEASUREMENT",
                "POLICY",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-precommitment-ledger",
                "LEDGER",
                ("src/verifier/layer4/precommit.py",),
                "Append-only precommitment selections, degrees of freedom and violation audit history.",
                "A declared evaluation envelope needs authoritative ordering and retained deviations to prevent post-result rewriting. Recording an envelope is a fork-checked local map assignment with exact duplicate idempotency, fork abort, local finality, and a separate-anchor boundary.",
                "Precommitment history is not an asset, market or real-money ledger.",
                "TRANSACTION",
            ),
            _spec(
                "vstd-retention-policy",
                "POLICY",
                ("src/verifier/layer4/availability.py",),
                "Artifact retrieval and retention-policy rules used to derive bounded availability states.",
                "A content address alone cannot establish retrievability; retention duration, locator and portability rules need explicit policy ownership. The source evaluates exact supplied retrieval bytes, content identity, locator, observation coordinates, missingness, and derived availability levels; it does not acquire them.",
                "A declared retention promise is not current availability or durable third-party custody without observation.",
                "MEASUREMENT",
            ),
            _spec(
                "vstd-scitt-evidence-protocol",
                "PROTOCOL",
                (
                    "src/verifier/interoperability/scitt/__init__.py",
                    "src/verifier/interoperability/scitt/adapter.py",
                    "src/verifier/interoperability/scitt/derived_subjects.py",
                    "src/verifier/interoperability/scitt/evidence_profiles.py",
                ),
                "Deterministic SCITT evidence-profile, derived-subject and adapter mapping over supplied records.",
                "Participant record shape and profile selection are protocol and policy questions even when no transport is performed.",
                "These paths perform no signing, transport, registration, ledger append, live acquisition, transaction commit, physical effect or financial effect.",
                "POLICY",
            ),
            _spec(
                "vstd-selected-source-admission",
                "POLICY",
                (
                    "scripts/admitted_root_binding.py",
                    "scripts/exact_materialized_member.py",
                    "scripts/exact_source_scope.py",
                    "scripts/windows_anchored_member.py",
                ),
                "Externally authorized source-member admission, anchored acquisition, cancellation and single-use commit tools.",
                "Selected source admission observes exact identity and bytes, applies caller-provided policy and commits one bounded handle, so control, observation, protocol and transaction roles are necessary.",
                "Admission covers only the supplied manifest, handle and selected members; it does not establish repository completeness, authorship, semantic correctness, release admissibility, durable replay, sandboxing, physical effect or financial effect.",
                "CONTROLLER",
                "MEASUREMENT",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-sim-artifact-publication",
                "PROTOCOL",
                ("src/verifier/interoperability/artifact_publish.py",),
                "Exact-byte SIM artifact upload and stored-response verification against Claim Garden.",
                "A SIM upload crosses a remote boundary with authentication, retry and finality questions distinct from simulation validity.",
                "Remote storage does not establish scientific validity, public release, physical effects, payment or publication authority.",
                "TRANSACTION",
            ),
            _spec(
                "vstd-systems-parser-protocol",
                "PROTOCOL",
                (
                    "src/verifier/runtime/namespace_rust_expansions.py",
                    "src/verifier/runtime/namespace_systems.py",
                    "src/verifier/runtime/namespace_systems_worker.py",
                ),
                "Parent-launched isolated-worker Rust and Bash syntax-census request and response protocol.",
                "The parent submits a fixed child-process command, while grammar byte pins, language selection, source identity and response ordering must agree across that process boundary.",
                "The fixed parser-child launch is not an owned command-to-effect endpoint. Static parsing expands no macros, sources no shell and proves neither subject reachability nor downstream effects.",
            ),
            _spec(
                "vstd-train-control-session",
                "CONTROLLER",
                ("src/verifier/corrigibility/train_control.py",),
                "Authenticated TRAIN action mediation, stop policy and bounded session event control.",
                "Training changes require explicit authority, timing, replay and intervention behavior rather than generic TRAIN ownership. Its lock-protected hash-linked EVENT chain is the locally authoritative bounded history used for capacity, admission and denial replay, so the LEDGER role remains explicit even though the history is not durable.",
                "Action or callback submission is not proof of downstream effect. The local EVENT ledger has no restart durability or reconciliation path and can omit an outcome when plan context cannot be resolved. Trusted-host mediation is not a sandbox; actual physical or financial endpoints accumulate ROBOT or FINBOT and their other applicable roles.",
                "LEDGER",
                "POLICY",
                "TRANSACTION",
            ),
            _spec(
                "vstd-tier1-evidence-ledger",
                "LEDGER",
                ("scripts/build_self_polish_tier1_ledger.py",),
                "Authoritative candidate mapping, bounded Git and pytest observations, replay-receipt consumption and Tier-1 ledger artifact generation.",
                "Candidate history, selected checker execution, observations and aggregation policy require explicit ledger, control, effect, protocol and transaction semantics.",
                "This local candidate subledger hard-codes the legacy 26-kind and 45-membership denominator; it establishes neither current 38-kind completeness, whole-tier closure, release readiness, sandboxing, physical effect nor financial authority.",
                "ACTUATOR",
                "CONTROLLER",
                "MEASUREMENT",
                "POLICY",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-source-provenance-observer",
                "SENSOR",
                (
                    "src/verifier/runtime/explanation_projection.py",
                    "src/verifier/runtime/prdel.py",
                    "src/verifier/runtime/self_polish_estate.py",
                ),
                "Read-only Git and source-state acquisition with bounded derived explanation, PRDEL and estate projections.",
                "Direct current-source acquisition and Git request/response have identity, timing, missingness, protocol and failure questions absent from static metadata.",
                "The observer stages derived bytes, and does not write subject source, establish hostile-host attestation, execute a checker, publish externally, control a physical endpoint or make a real-money decision. Only the mutable worktree-state capture in self_polish_estate.py runs Git with repository-configured fsmonitor disabled; the read-only object-database helpers in explanation_projection.py and prdel.py assert neither index refresh nor fsmonitor behavior.",
                "MEASUREMENT",
                "PROTOCOL",
                "TRANSACTION",
            ),
            _spec(
                "vstd-verifier-native-execution-controller",
                "VERIFIER",
                ("src/verifier/domains/verifier_execution.py",),
                "Bounded native child-process launch, Windows Job control, resource observation and limit evaluation.",
                "Launching and terminating a process from observed resource feedback is an effectful verification controller, not a passive VERIFIER declaration.",
                "The fixed parent-child exchange and host counters are not a sandbox, hostile-host attestation, semantic correctness proof, physical controller, ROBOT endpoint or financial authority.",
                "ACTUATOR",
                "CONTROLLER",
                "MEASUREMENT",
                "POLICY",
                "PROTOCOL",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-verifier-run-constraint-controller",
                "VERIFIER",
                ("src/verifier/domains/contracts/verifier_run_constraints.py",),
                "In-process traced-replay execution, observation and resource-allowance termination for selected VERIFIER constraints.",
                "Invoking native replay callbacks and stopping on selected trace allowances creates control, observation and policy responsibilities beyond static constraint data. Replay does not transfer a downstream worker's ACTUATOR role.",
                "The trusted in-process call has no participant or process protocol boundary and is not a sandbox, physical controller, ROBOT endpoint or real-money decision.",
                "CONTROLLER",
                "MEASUREMENT",
                "POLICY",
                "SENSOR",
                "TRANSACTION",
            ),
            _spec(
                "vstd-workflow-parser-protocol",
                "PROTOCOL",
                (
                    "src/verifier/runtime/namespace_workflow_worker.py",
                    "src/verifier/runtime/namespace_workflows.py",
                ),
                "Parent-launched isolated-worker YAML workflow census, reference resolution and command declaration protocol.",
                "The parent submits a fixed child-process command, while parser byte pins, selected references, duplicate-key handling and response binding cross that process boundary.",
                "The fixed parser-child launch is not an owned command-to-effect endpoint. Discovery parses declarations only; it downloads no action and executes no workflow command.",
            ),
        ),
        key=lambda item: item.object_id,
    )
)


# ``SEMANTIC_OWNERSHIP_SPECS`` remains the exact normative partition catalog:
# ``package_semantic_review_partitions`` proves that its independently owned
# partitions form precisely that denominator.  Aggregate-only self-hosting
# paths and ready standalone rows are admitted into this explicit view instead
# of silently changing that independently checked contract.  Blocked rows never
# enter either view.
_AGGREGATE_SELF_HOSTED_SPECS = _extend_exact_owner_paths(
    SEMANTIC_OWNERSHIP_SPECS,
    "vstd-test-namespace-admission-regressions",
    _AGGREGATE_TEST_PATHS,
)
def _reviewed_stored_specializations(spec: SemanticOwnershipSpec) -> tuple[str, ...]:
    """Bind one exact stored order separately from the canonical source spec."""
    registered = {row.object_id: row for row in REVIEWED_RETAINED_OWNER_SPECS}
    if registered.get(spec.object_id) != spec:
        raise ValueError("REVIEWED_OWNER_FULL_SPEC_DIFFERS")
    if set(_REVIEWED_AGENCY_STORED_SPECIALIZATIONS) != set(_REVIEWED_AGENCY_HANDOFF_IDS):
        raise ValueError("REVIEWED_AGENCY_STORED_VECTOR_SELECTION_DIFFERS")
    if spec.object_id == "vstd-harness":
        if spec != _reviewed_harness_spec():
            raise ValueError("REVIEWED_HARNESS_STORED_SPECIALIZATIONS_DIFFER")
        return _HARNESS_STORED_SPECIALIZATIONS
    if spec.object_id == "vstd-environment":
        if spec != _reviewed_environment_spec() or spec.specializations != ("MEASUREMENT", "POLICY", "SENSOR"):
            raise ValueError("REVIEWED_ENV_STORED_SPECIALIZATIONS_DIFFER")
        return ("MEASUREMENT", "SENSOR", "POLICY")
    if spec.object_id not in _REVIEWED_AGENCY_HANDOFF_IDS:
        return spec.specializations
    stored = _REVIEWED_AGENCY_STORED_SPECIALIZATIONS[spec.object_id]
    if type(stored) is not tuple or any(type(role) is not str for role in stored) or len(stored) != len(set(stored)) or tuple(sorted(stored)) != spec.specializations:
        raise ValueError("REVIEWED_AGENCY_STORED_SPECIALIZATIONS_DIFFER")
    return stored


def _reviewed_agency_rows_for_aggregation(rows: tuple[SemanticOwnershipSpec, ...]) -> tuple[SemanticOwnershipSpec, ...]:
    """Conserve exact reviewed rows while retaining original readiness sidecars."""
    expected = {spec.object_id: spec for spec in REVIEWED_RETAINED_OWNER_SPECS
                if spec.object_id in _REVIEWED_AGENCY_HANDOFF_IDS}
    if len(expected) != len(_REVIEWED_AGENCY_HANDOFF_IDS) or set(expected) != set(_REVIEWED_AGENCY_HANDOFF_IDS):
        raise ValueError("REVIEWED_AGENCY_HANDOFF_SELECTION_DIFFERS")
    if not rows:
        return rows
    ids = tuple(sorted(row.object_id for row in rows))
    if ids != _REVIEWED_AGENCY_HANDOFF_IDS or any(row != expected[row.object_id] for row in rows):
        raise ValueError("REVIEWED_AGENCY_AGGREGATE_SPEC_DIFFERS")
    return ()


def _reviewed_harness_rows_for_aggregation(rows: tuple[SemanticOwnershipSpec, ...]) -> tuple[SemanticOwnershipSpec, ...]:
    """Reconcile exact component views; preserve their source readiness sidecars."""
    views = {row.object_id: row for row in _reviewed_harness_component_views()}
    selected = [row for row in rows if row.object_id in views]
    expected = [row for row in _SYSTEMS_ACCEPTED_SPECS if row.object_id in views]
    if (len(selected) != len({row.object_id for row in selected})
            or set(row.object_id for row in selected) != set(row.object_id for row in expected)
            or any(row != views[row.object_id] for row in selected)):
        raise ValueError("HARNESS_COMPOUND_AGGREGATE_COMPONENT_DIFFERS")
    return tuple(row for row in rows if row.object_id not in views)


AGGREGATED_SEMANTIC_OWNERSHIP_SPECS = tuple(
    sorted(
        (*_AGGREGATE_SELF_HOSTED_SPECS, *_reviewed_agency_rows_for_aggregation(_AGENCY_ACCEPTED_SPECS), *_reviewed_harness_rows_for_aggregation(_SYSTEMS_ACCEPTED_SPECS)),
        key=lambda item: item.object_id,
    )
)


# This mirrors the installed typed-composition contract.  It is deliberately
# central here because source-ownership aggregation must resolve exact target
# IDs and kinds, while ``validate_object_layout`` only checks slot shape.
_AGGREGATE_OPERAND_KINDS: dict[str, dict[str, tuple[str, ...]]] = {
    "ACTOR": {"representation": ("HUMAN", "AGENT", "BOT"), "root_human": ("HUMAN",)},
    "COLLECTIVE": {"roles": ("ROLE",)},
    "IDENTITY": {"actor": ("ACTOR",), "role": ("ROLE",)},
    "OWNER": {"actor": ("ACTOR",), "object": ("OBJECT",)},
    "RECEIPT": {"subject": ("OBJECT",), "hardware": ("HARDWARE",)},
    "EVENT": {"time": ("TIME",), "space": ("SPACE",), "meaning": ("OBJECT",)},
    "BENCH": {"verifier": ("VERIFIER",), "data": ("DATA",)},
    "TRAIN": {"data": ("DATA",), "events": ("EVENT",), "bench": ("BENCH",), "arch": ("ARCH",)},
    "MODEL": {
        "train": ("TRAIN",),
        "data": ("DATA",),
        "events": ("EVENT",),
        "bench": ("BENCH",),
        "arch": ("ARCH",),
        "env": ("ENV",),
        "hardware": ("HARDWARE",),
    },
    "AGENT": {"model": ("MODEL",), "harness": ("HARNESS",), "env": ("ENV",)},
    "SIM": {"data": ("DATA",), "verifier": ("VERIFIER",), "objects": ("OBJECT",), "env": ("ENV",)},
    "BOT": {"agent": ("AGENT",), "sim": ("SIM",), "env": ("ENV",)},
    "GRAPH": {"members": ("OBJECT",)},
}
_INVENTED_TARGET_TOKENS = ("unresolved", "placeholder", "invented")


def _aggregate_cycle_members(graph: Mapping[str, tuple[str, ...]]) -> tuple[str, ...]:
    state: dict[str, int] = {}
    stack: list[str] = []
    members: set[str] = set()

    def visit(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for target in graph.get(node, ()):
            if target not in graph:
                continue
            if state.get(target, 0) == 0:
                visit(target)
            elif state.get(target) == 1:
                members.update(stack[stack.index(target):])
        stack.pop()
        state[node] = 2

    for node in sorted(graph):
        if state.get(node, 0) == 0:
            visit(node)
    return tuple(sorted(members))


def aggregate_operand_findings(
    specs: Iterable[SemanticOwnershipSpec] = AGGREGATED_SEMANTIC_OWNERSHIP_SPECS,
    *, namespace_document: dict[str, Any] | None = None,
) -> tuple[AggregateFinding, ...]:
    """Resolve aggregate operand IDs, kinds and cycles without inventing facts.

    Missing required operands are typed UNKNOWN blockers.  They are never
    converted into applicability refutations or DOES_NOT_APPLY decisions.
    Targets resolve through either an audited semantic owner row or the exact
    installed graph declaration that compiles to ``objects.vstd``.  ``OBJECT``
    in an allowed-kind position means any exact known graph object, not a
    generic OBJECT fallback row.
    """
    selected = tuple(specs)
    findings: list[AggregateFinding] = []
    contextual = []
    for item in selected:
        if item.object_id == "vstd-package-graph":
            try:
                item, _layout = _protected_graph_source_context(item, namespace_document)
            except (KeyError, TypeError, ValueError):
                findings.append(AggregateFinding("GRAPH_OWNER_CONTEXT_REQUIRED", item.object_id,
                    "The protected GRAPH source declaration requires its complete selected namespace; no catalog membership is substituted."))
        contextual.append(item)
    selected = tuple(contextual)
    owners: dict[str, list[SemanticOwnershipSpec]] = {}
    for item in selected:
        owners.setdefault(item.object_id, []).append(item)
    for object_id, rows in sorted(owners.items()):
        if len(rows) > 1:
            findings.append(AggregateFinding(
                "OPERAND_TARGET_OWNER_DUPLICATED",
                object_id,
                "An exact operand target ID resolves to more than one audited owner row.",
                target_id=object_id,
            ))
    by_id = {object_id: rows[0] for object_id, rows in owners.items()}

    for item in selected:
        role_rows: dict[str, list[tuple[str, ...]]] = {}
        for role, targets in item.operands:
            role_rows.setdefault(role, []).append(targets)
        for role, rows in sorted(role_rows.items()):
            if len(rows) > 1:
                findings.append(AggregateFinding(
                    "OPERAND_ROLE_DUPLICATED",
                    item.object_id,
                    "An operand role occurs more than once; the required relation is ambiguous.",
                    operand_role=role,
                ))

        layout = _AGGREGATE_OPERAND_KINDS.get(item.primary_kind, {})
        if item.primary_kind == "HYPER":
            if not role_rows:
                findings.append(AggregateFinding(
                    "OPERAND_UNBOUND",
                    item.object_id,
                    "No exact relation is bound; applicability remains UNKNOWN, never DOES_NOT_APPLY.",
                ))
        else:
            for role in sorted(set(role_rows) - set(layout)):
                findings.append(AggregateFinding(
                    "OPERAND_ROLE_UNKNOWN",
                    item.object_id,
                    "The operand role is absent from the installed typed-composition contract.",
                    operand_role=role,
                ))
            for role, required in sorted(layout.items()):
                rows = role_rows.get(role, [])
                targets = rows[0] if len(rows) == 1 else ()
                if not targets:
                    findings.append(AggregateFinding(
                        "OPERAND_UNBOUND",
                        item.object_id,
                        "No exact source-audited target is bound; applicability remains UNKNOWN, never DOES_NOT_APPLY.",
                        operand_role=role,
                        required_kinds=required,
                    ))

        for role, rows in sorted(role_rows.items()):
            required = layout.get(role, ())
            for targets in rows:
                if len(targets) != len(set(targets)):
                    findings.append(AggregateFinding(
                        "OPERAND_TARGET_DUPLICATED",
                        item.object_id,
                        "One operand role repeats a target ID; multiplicity cannot be inferred from duplication.",
                        operand_role=role,
                    ))
                for target_id in targets:
                    if any(token in target_id.lower() for token in _INVENTED_TARGET_TOKENS):
                        findings.append(AggregateFinding(
                            "OPERAND_TARGET_INVENTED",
                            item.object_id,
                            "A placeholder-shaped identifier is not an audited graph object.",
                            operand_role=role,
                            target_id=target_id,
                            required_kinds=required,
                        ))
                        continue
                    target_rows = owners.get(target_id, [])
                    installed_kind = _INSTALLED_OBJECT_KINDS.get(target_id)
                    if not target_rows and installed_kind is None:
                        findings.append(AggregateFinding(
                            "OPERAND_TARGET_MISSING",
                            item.object_id,
                            "The exact target ID has neither an audited semantic owner row nor an installed registry declaration.",
                            operand_role=role,
                            target_id=target_id,
                            required_kinds=required,
                        ))
                        continue
                    if len(target_rows) > 1:
                        continue
                    target_kind = (
                        target_rows[0].primary_kind if target_rows else installed_kind
                    )
                    if (
                        installed_kind is not None
                        and target_rows
                        and target_rows[0].primary_kind != installed_kind
                    ):
                        findings.append(AggregateFinding(
                            "OPERAND_TARGET_REGISTRY_KIND_DIFFERS",
                            item.object_id,
                            f"The semantic owner kind is {target_rows[0].primary_kind}; the installed registry kind is {installed_kind}.",
                            operand_role=role,
                            target_id=target_id,
                            required_kinds=required,
                        ))
                        continue
                    if required and "OBJECT" not in required and target_kind not in required:
                        findings.append(AggregateFinding(
                            "OPERAND_TARGET_KIND_DIFFERS",
                            item.object_id,
                            f"The exact target kind is {target_kind}; the slot requires {', '.join(required)}.",
                            operand_role=role,
                            target_id=target_id,
                            required_kinds=required,
                        ))

    graph = {
        item.object_id: tuple(
            target
            for _role, targets in item.operands
            for target in targets
            if target in by_id
        )
        for item in selected
        if len(owners[item.object_id]) == 1
    }
    for object_id in _aggregate_cycle_members(graph):
        findings.append(AggregateFinding(
            "OPERAND_CYCLE",
            object_id,
            "The aggregate operand graph contains a directed cycle.",
        ))
    return tuple(sorted(set(findings), key=_AGGREGATE_FINDING_KEY))


def api_surface_overlay_findings(
    specs: Iterable[SemanticOwnershipSpec] = AGGREGATED_SEMANTIC_OWNERSHIP_SPECS,
    *,
    admitted: Iterable[Any] | None = None,
) -> tuple[AggregateFinding, ...]:
    """Cross-check API admissions against ownership without concatenating rows."""
    selected = tuple(specs)
    api_rows = tuple(_api_surface_admission.ADMITTED if admitted is None else admitted)
    by_id: dict[str, list[SemanticOwnershipSpec]] = {}
    by_path: dict[str, list[str]] = {}
    for item in selected:
        by_id.setdefault(item.object_id, []).append(item)
        for path in item.owned_paths:
            by_path.setdefault(path, []).append(item.object_id)
    findings: list[AggregateFinding] = []
    for owner in api_rows:
        rows = by_id.get(owner.owner_id, [])
        if not rows:
            findings.append(AggregateFinding(
                "API_OWNER_MISSING",
                owner.owner_id,
                "The admitted API owner ID is absent from semantic ownership.",
            ))
            continue
        if len(rows) > 1:
            findings.append(AggregateFinding(
                "API_OWNER_DUPLICATED",
                owner.owner_id,
                "The admitted API owner ID resolves to multiple semantic rows.",
            ))
            continue
        row = rows[0]
        if row.primary_kind != owner.primary_kind:
            findings.append(AggregateFinding(
                "API_OWNER_KIND_DIFFERS",
                owner.owner_id,
                f"API admission names {owner.primary_kind}; semantic ownership names {row.primary_kind}.",
            ))
        if row.owned_paths != owner.owned_paths:
            findings.append(AggregateFinding(
                "API_OWNER_PATHS_DIFFER",
                owner.owner_id,
                "API admission and semantic ownership do not name the same exact path denominator.",
            ))
        for path in owner.owned_paths:
            path_owners = tuple(sorted(by_path.get(path, ())))
            if path_owners != (owner.owner_id,):
                findings.append(AggregateFinding(
                    "API_PATH_OWNER_DIFFERS",
                    owner.owner_id,
                    f"The API path resolves to semantic owners {path_owners or ('none',)}.",
                    target_id=path,
                ))
    return tuple(sorted(set(findings), key=_AGGREGATE_FINDING_KEY))


def _portable(path: str) -> PurePosixPath:
    if type(path) is not str or not path or "\\" in path:
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_PATH_NOT_PORTABLE")
    portable = PurePosixPath(path)
    if (
        portable.is_absolute()
        or portable.as_posix() != path
        or not portable.parts
        or any(part in {"", ".", ".."} for part in portable.parts)
        or re.match(r"^[A-Za-z]:", portable.parts[0])
    ):
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_PATH_NOT_PORTABLE")
    return portable


def validate_catalog(
    source_root: str | Path,
    specs: Iterable[SemanticOwnershipSpec] = SEMANTIC_OWNERSHIP_SPECS,
    *,
    registry: Mapping[str, Any] | None = None,
    namespace_document: dict[str, Any] | None = None,
    qualify_current_harness_applicability: bool = False,
) -> tuple[SemanticOwnershipSpec, ...]:
    """Validate IDs, roles and paths, with a distinct current HARNESS option."""
    from verifier.runtime.namespace_contracts import (
        ancestors,
        compatible_specialization,
        namespace_registry,
    )
    from verifier.core.namespace import NamespaceObject, validate_object_layout

    root = Path(source_root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_ROOT_NOT_DIRECTORY")
    selected = tuple(specs)
    if not selected:
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_EMPTY")
    if any(type(item) is not SemanticOwnershipSpec for item in selected):
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_SPEC_INVALID")
    ids = [item.object_id for item in selected]
    if len(ids) != len(set(ids)):
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_ID_DUPLICATED")
    installed = namespace_registry() if registry is None else registry
    owners: dict[str, str] = {}
    for item in selected:
        reviewed_hyper = next(
            (spec for spec in REVIEWED_RETAINED_OWNER_SPECS if spec.object_id == "vstd-hypergraph"),
            None,
        )
        # Operand target order is part of the core object identity. Only this
        # complete reviewed declaration preserves its exact retained order.
        if item.object_id == "vstd-hypergraph" and (
            item != reviewed_hyper
            or item.operands != (("subjects", ("vstd-package-object", "verifier-core-self")),)
        ):
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_REVIEWED_HYPER_DIFFERS")
        if re.fullmatch(r"[a-z][a-z0-9-]{2,95}", item.object_id) is None:
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_ID_INVALID")
        if item.primary_kind not in installed or any(
            kind not in installed for kind in item.specializations
        ):
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_KIND_UNREGISTERED")
        if item.primary_kind in item.specializations or item.specializations != tuple(
            sorted(set(item.specializations))
        ):
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_SPECIALIZATIONS_INVALID")
        for kind in item.specializations:
            if installed[kind].extends is None:
                raise ValueError(
                    "PACKAGE_SEMANTIC_OWNERSHIP_SPECIALIZATION_NOT_REFINEMENT"
                )
            if not compatible_specialization(installed, item.primary_kind, kind):
                raise ValueError(
                    "PACKAGE_SEMANTIC_OWNERSHIP_SPECIALIZATION_BASE_DIFFERS"
                )
        decisions = item.root_role_decisions
        if (
            type(decisions) is not tuple
            or any(type(decision) is not RootRoleDecision for decision in decisions)
            or tuple(sorted(decisions, key=lambda decision: decision.kind)) != decisions
            or len({decision.kind for decision in decisions}) != len(decisions)
        ):
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_ROOT_ROLES_INVALID")
        for decision in decisions:
            if (
                decision.kind not in installed
                or installed[decision.kind].extends is not None
                or decision.kind == item.primary_kind
                or decision.status not in {"APPLIES", "DOES_NOT_APPLY"}
                or type(decision.reason) is not str
                or not decision.reason.strip()
            ):
                raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_ROOT_ROLE_INVALID")
        if item.operands != tuple(sorted(item.operands)) or len(
            {role for role, _targets in item.operands}
        ) != len(item.operands):
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_OPERANDS_INVALID")
        for role, targets in item.operands:
            if (
                re.fullmatch(r"[a-z][a-z0-9_]{0,63}", role) is None
                or not targets
                or (
                    targets != tuple(sorted(set(targets)))
                    and not (
                        item == reviewed_hyper
                        and role == "subjects"
                        and targets == ("vstd-package-object", "verifier-core-self")
                    )
                )
                or any(
                    re.fullmatch(r"[a-z][a-z0-9-]{2,95}", target) is None
                    for target in targets
                )
            ):
                raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_OPERANDS_INVALID")
        if item.object_id == "vstd-harness":
            _validate_harness_source_context(
                item, namespace_document,
                current_applicability_root=root if qualify_current_harness_applicability else None,
            )
        if item.object_id == "vstd-package-graph" and namespace_document is None:
            raise ValueError("GRAPH_OWNER_CONTEXT_REQUIRED")
        base_kind = ancestors(installed, item.primary_kind)[-1]
        try:
            if item.object_id == "vstd-package-graph":
                _contextual, layout = _protected_graph_source_context(item, namespace_document)
            else:
                layout = NamespaceObject.create(
                    item.object_id,
                    base_kind,
                    {"representation_role": item.representation_role},
                    {role: list(targets) for role, targets in item.operands},
                )
                validate_object_layout(layout)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "PACKAGE_SEMANTIC_OWNERSHIP_TYPED_LAYOUT_INVALID: "
                + item.object_id
            ) from exc
        if not item.owned_paths or item.owned_paths != tuple(
            sorted(set(item.owned_paths))
        ):
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_PATHS_INVALID")
        for value in (
            item.representation_role,
            item.necessity_reason,
            item.consequence_boundary,
        ):
            if type(value) is not str or not value.strip():
                raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_REASON_REQUIRED")
        for value in item.owned_paths:
            portable = _portable(value)
            previous = owners.setdefault(value, item.object_id)
            if previous != item.object_id:
                raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_PATH_DUPLICATED")
            candidate = root.joinpath(*portable.parts)
            try:
                resolved = candidate.resolve(strict=True)
            except OSError as exc:
                raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_PATH_MISSING") from exc
            if not resolved.is_relative_to(root) or not resolved.is_file():
                raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_PATH_INVALID")
    return tuple(sorted(selected, key=lambda item: item.object_id))


def catalog_document(
    source_root: str | Path,
    specs: Iterable[SemanticOwnershipSpec] = SEMANTIC_OWNERSHIP_SPECS,
    *,
    namespace_document: dict[str, Any] | None = None,
    qualify_current_harness_applicability: bool = False,
) -> dict[str, Any]:
    """Return source declarations under the selected exact catalog context."""
    rows = [asdict(item) for item in validate_catalog(
        source_root, specs, namespace_document=namespace_document,
        qualify_current_harness_applicability=qualify_current_harness_applicability,
    )]
    payload = {
        "schema_version": SCHEMA_VERSION,
        "claim_boundary": CLAIM_BOUNDARY,
        "objects": rows,
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return {**payload, "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}


# Pure census completeness.  Inputs are a caller-supplied candidate census and
# semantic specs; no filesystem, Git or process state is read.  Generic OBJECT
# rows are fallback claims: they are reported, never counted as ownership.
MANIFEST_PATH = "objects.vstd"
GENERIC_FALLBACK_KIND = "OBJECT"
FAILURE_UNOWNED = "UNOWNED_CENSUS_PATH"
FAILURE_GENERIC_FALLBACK_ONLY = "GENERIC_OBJECT_FALLBACK_ONLY"
FAILURE_DUPLICATE_OWNER = "DUPLICATE_OWNER"
FAILURE_MISSING_OWNED_PATH = "OWNED_PATH_NOT_IN_CENSUS"
FAILURE_MANIFEST_SELF_OWNED = "MANIFEST_SELF_OWNERSHIP"
_BROAD_PATTERN_CHARACTERS = frozenset("*?[]{}")


@dataclass(frozen=True, slots=True)
class CompletenessFailure:
    """One exact reason a census path lacks a single specific semantic owner."""

    kind: str
    path: str
    owners: tuple[str, ...]
    fallback_owners: tuple[str, ...]
    reason: str
    next_action: str

    def render(self) -> str:
        owners = ", ".join(self.owners) or "none"
        fallback = ", ".join(self.fallback_owners) or "none"
        return (
            f"{self.kind} {self.path} | owners: {owners} | generic fallback: "
            f"{fallback} | reason: {self.reason} | next: {self.next_action}"
        )


def _completeness_path(value: object, *, field: str) -> str:
    """Admit one exact portable repository-relative file path or refuse it."""
    if type(value) is not str or not value or value != value.strip():
        raise ValueError(f"PACKAGE_SEMANTIC_OWNERSHIP_{field}_PATH_MALFORMED")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"PACKAGE_SEMANTIC_OWNERSHIP_{field}_PATH_MALFORMED")
    if _BROAD_PATTERN_CHARACTERS.intersection(value):
        raise ValueError(f"PACKAGE_SEMANTIC_OWNERSHIP_{field}_PATTERN_REFUSED")
    _portable(value)
    return value


def _census_paths(census_paths: object) -> tuple[str, ...]:
    if isinstance(census_paths, (str, bytes, bytearray, Mapping)) or not isinstance(
        census_paths, Iterable
    ):
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_CENSUS_INVALID")
    paths = tuple(_completeness_path(item, field="CENSUS") for item in census_paths)
    if len(set(paths)) != len(paths):
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_CENSUS_DUPLICATED")
    return paths


def _completeness_specs(
    specs: Iterable[SemanticOwnershipSpec],
) -> tuple[SemanticOwnershipSpec, ...]:
    selected = tuple(specs)
    if any(type(item) is not SemanticOwnershipSpec for item in selected):
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_SPEC_INVALID")
    ids = [item.object_id for item in selected]
    if len(ids) != len(set(ids)):
        raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_ID_DUPLICATED")
    for item in selected:
        if type(item.primary_kind) is not str or not item.primary_kind.strip():
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_KIND_INVALID")
        owned = item.owned_paths
        if type(owned) is not tuple:
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_OWNED_PATHS_INVALID")
        for path in owned:
            _completeness_path(path, field="OWNED")
        if owned != tuple(sorted(set(owned))):
            raise ValueError("PACKAGE_SEMANTIC_OWNERSHIP_OWNED_PATHS_INVALID")
    return selected


def completeness_failures(
    census_paths: Iterable[str],
    specs: Iterable[SemanticOwnershipSpec] = SEMANTIC_OWNERSHIP_SPECS,
    *,
    manifest_path: str | None = None,
) -> tuple[CompletenessFailure, ...]:
    """Return every census path lacking exactly one specific semantic owner.

    ``census_paths`` must already be the exact candidate census (tracked and
    nonignored files; ignored files never enter it).  The only exclusion is the
    caller-named ``manifest_path``; no pattern, suffix or lookalike is excluded.
    Malformed, broad, traversing or duplicated inputs raise ``ValueError``.
    Ownership gaps are returned as typed failures sorted by path then kind.
    """
    census = _census_paths(census_paths)
    selected = _completeness_specs(specs)
    manifest = (
        None if manifest_path is None else _completeness_path(manifest_path, field="MANIFEST")
    )
    specific: dict[str, list[str]] = {}
    fallback: dict[str, list[str]] = {}
    for item in selected:
        bucket = fallback if item.primary_kind == GENERIC_FALLBACK_KIND else specific
        for path in item.owned_paths:
            bucket.setdefault(path, []).append(item.object_id)

    def owners_of(path: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
        return tuple(sorted(specific.get(path, ()))), tuple(sorted(fallback.get(path, ())))

    present = set(census)
    evaluated = present if manifest is None else present - {manifest}
    failures: list[CompletenessFailure] = []
    for path in sorted(set(specific) | set(fallback)):
        owners, generic = owners_of(path)
        if path == manifest:
            failures.append(CompletenessFailure(
                FAILURE_MANIFEST_SELF_OWNED, path, owners, generic,
                "the root manifest cannot own itself",
                "remove the manifest row; the manifest gate binds objects.vstd separately",
            ))
        elif path not in present:
            failures.append(CompletenessFailure(
                FAILURE_MISSING_OWNED_PATH, path, owners, generic,
                "owned path is absent from the supplied candidate census",
                "remove the row or restore this exact path to the census source before re-auditing",
            ))
    for path in sorted(evaluated):
        owners, generic = owners_of(path)
        if len(owners) > 1 or (owners and generic):
            failures.append(CompletenessFailure(
                FAILURE_DUPLICATE_OWNER, path, owners, generic,
                "more than one owner claims this path, or a generic fallback overlaps a specific owner",
                "assign the path to exactly one specific semantic object and drop generic fallback claims",
            ))
        elif owners:
            continue
        elif generic:
            failures.append(CompletenessFailure(
                FAILURE_GENERIC_FALLBACK_ONLY, path, (), generic,
                "only generic OBJECT fallback claims this path; fallback is not semantic ownership",
                "assign a specific primary kind with an exact audited necessity reason and boundary",
            ))
        else:
            failures.append(CompletenessFailure(
                FAILURE_UNOWNED, path, (), (),
                "candidate census path has no specific semantic owner",
                "add one audited SemanticOwnershipSpec with a specific kind and this exact path",
            ))
    return tuple(sorted(failures, key=lambda item: (item.path, item.kind)))


__all__ = [
    "AGGREGATED_SEMANTIC_OWNERSHIP_SPECS",
    "AGGREGATE_BATCH_STATUSES",
    "AGGREGATE_BLOCKER_SIDECARS",
    "AGGREGATE_UNRESOLVED_SIDECARS",
    "AggregateBatchStatus",
    "AggregateFinding",
    "CLAIM_BOUNDARY",
    "CompletenessFailure",
    "FAILURE_DUPLICATE_OWNER",
    "FAILURE_GENERIC_FALLBACK_ONLY",
    "FAILURE_MANIFEST_SELF_OWNED",
    "FAILURE_MISSING_OWNED_PATH",
    "FAILURE_UNOWNED",
    "MANIFEST_PATH",
    "SCHEMA_VERSION",
    "SEMANTIC_OWNERSHIP_SPECS",
    "SemanticOwnershipSpec",
    "aggregate_operand_findings",
    "api_surface_overlay_findings",
    "catalog_document",
    "completeness_failures",
    "validate_catalog",
]


_PROTECTED_GRAPH_SOURCE_ID = "vstd-package-graph"

_PROTECTED_GRAPH_SOURCE_PATHS = (
    "src/verifier/domains/contracts/graph_closure.py",
    "src/verifier/domains/contracts/graph_lineage.py",
    "src/verifier/domains/contracts/graph_order.py",
    "src/verifier/domains/contracts/graph_statics.py",
)

_PROTECTED_GRAPH_SOURCE_FIELDS = frozenset({
    "element_kind", "scope", "nodes_digest", "edges_digest",
    "source_refresh_coordinate", "source_semantic_profile",
})

def _protected_graph_source_context(
    spec: Any, namespace_document: dict[str, Any] | None,
) -> tuple[Any, Any]:
    """Require selected instance context before validating a source template.

    The source template's empty operand tuple is a context-required recipe,
    never a valid ordinary GRAPH instance. It does not pass an ordinary layout
    validator, and callers lacking this document must continue to refuse it.
    The template itself remains the source-catalog identity; the returned
    contextual specification is additional evidence for this selected layout.

    Input transport must first be bounded by the existing manifest reader.
    This check establishes only the GRAPH layout and exact member denominator.
    The handoff capture must also validate the complete adapter, dependency
    commitments, source profile, source census, evidence and physical owners.
    """
    from verifier.core.namespace import NamespaceObject, validate_object_layout

    registered = [row for row in REVIEWED_RETAINED_OWNER_SPECS
                  if row.object_id == _PROTECTED_GRAPH_SOURCE_ID]
    if (len(registered) != 1 or spec != registered[0]
            or spec.primary_kind != "GRAPH"
            or spec.owned_paths != _PROTECTED_GRAPH_SOURCE_PATHS
            or spec.operands != ()
            or _reviewed_stored_specializations(spec) != ("POLICY",)):
        raise ValueError("GRAPH_OWNER_SOURCE_TEMPLATE_DIFFERS")
    if type(namespace_document) is not dict:
        raise ValueError("GRAPH_OWNER_CONTEXT_REQUIRED")
    namespace = namespace_document.get("namespace")
    if type(namespace) is not dict or type(namespace.get("objects")) is not list:
        raise ValueError("GRAPH_OWNER_NAMESPACE_LAYOUT_UNSUPPORTED")
    rows = namespace["objects"]
    if (not rows or len(rows) > 100_000
            or any(type(row) is not dict for row in rows)):
        raise ValueError("GRAPH_OWNER_NAMESPACE_BOUND")
    identifiers = [row.get("object_id") for row in rows]
    if (any(type(identifier) is not str or not 0 < len(identifier) <= 512
            for identifier in identifiers)
            or len(identifiers) != len(set(identifiers))):
        raise ValueError("GRAPH_OWNER_NAMESPACE_IDS_INVALID")
    subjects = [row for row in rows if row["object_id"] == spec.object_id]
    if len(subjects) != 1 or subjects[0].get("kind") != "GRAPH":
        raise ValueError("GRAPH_OWNER_SUBJECT_DIFFERS")
    graph = subjects[0]
    payload, operands = graph.get("payload"), graph.get("operands")
    if (type(payload) is not dict
            or set(payload) != _PROTECTED_GRAPH_SOURCE_FIELDS
            or payload.get("element_kind") != "OBJECT"
            or payload.get("scope") != "retained_directed_graph"
            or type(operands) is not dict or set(operands) != {"members"}
            or type(operands["members"]) is not list):
        raise ValueError("GRAPH_OWNER_PROTECTED_LAYOUT_DIFFERS")
    members = operands["members"]
    if (any(type(identifier) is not str for identifier in members)
            or len(members) != len(set(members))
            or set(members) != set(identifiers) - {spec.object_id}):
        raise ValueError("GRAPH_OWNER_MEMBERS_INCOMPLETE")
    layout = NamespaceObject.create(spec.object_id, "GRAPH", payload, operands)
    validate_object_layout(layout)
    contextual = replace(spec, operands=(("members", tuple(members)),))
    return contextual, layout
