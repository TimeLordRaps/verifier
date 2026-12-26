# Terminology: carriage return and line feed (CRLF); identifier (ID); line feed (LF).
"""Installed package-variant closure profiles for Verifier Standard (VSTD) Polish 1--3.

Terminology: central processing unit (CPU).

The ordinary object routes describe retained runtime subjects.  Verifier's own
``objects.vstd`` instead admits reviewed source representations.  A source
route therefore proves the adaptation boundary while every behavioral route is
still assessed as either necessary or conditionally non-triggered.  These
profiles pin that combined denominator independently of the runtime catalogs so
that three passing ``KIND-N.90`` routes can never erase behavioral work.

Profiles are current-package contracts, not universal claims about every object
variant.  Local namespace extensions need their own profile and remain UNKNOWN.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
import inspect
from pathlib import Path
from typing import Any, Iterator, Mapping

from verifier.core.namespace import ObjectKind
from verifier.runtime.namespace_contracts import namespace_registry
from verifier.runtime.tier_zero_profile import (
    validate_applicability_binding,
    value_digest,
)


SCHEMA = "verifier-installed-package-contract-profiles-1"
VERSION = "verifier-installed-package-variant-closure-1"
MATRIX_SCHEMA = "verifier-package-tier-zero-through-three-contract-matrix-1"
BASE_CORE_KIND_COUNT = 26
PACKAGE_ADDED_KIND_COUNT = 12
PACKAGE_KIND_COUNT = 38
MATRIX_KIND_DENOMINATOR = PACKAGE_KIND_COUNT
MATRIX_REPOSITORY_ADMISSION_DENOMINATOR = 9
MATRIX_ADMISSION_OBLIGATION_DENOMINATOR = 36
MATRIX_PROFILE_OBLIGATION_DENOMINATOR = 62
MATRIX_FAMILY_OBLIGATION_DENOMINATOR = 71
MATRIX_BASE_CORE_ROUTE_DENOMINATOR = 194
MATRIX_PACKAGE_ADDED_ROUTE_DENOMINATOR = 104
MATRIX_ROUTE_DENOMINATOR = 298
MATRIX_DEFINED_OBLIGATION_DENOMINATOR = 369


# This namespace denominator is independent of the route tables below. A kind
# disappearing from the registry and its profile in the same edit must still
# be reported as an omission rather than accepted as a smaller new universe.
_EXPECTED_BASE_CORE_KINDS = (
    "ACTOR", "AGENT", "ARCH", "BENCH", "BOT", "COLLECTIVE", "DATA", "ENV",
    "EVENT", "GRAPH", "HARDWARE", "HARNESS", "HUMAN", "HYPER", "IDENTITY",
    "MODEL", "OBJECT", "OWNER", "RECEIPT", "ROLE", "SIM", "SPACE", "TIME",
    "TOKEN", "TRAIN", "VERIFIER",
)
_EXPECTED_PACKAGE_ADDED_KINDS = (
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "POLICY", "PROTOCOL", "ROBOT", "SENSOR", "TRANSACTION",
)
_EXPECTED_NAMESPACE_KINDS = tuple(sorted(
    {*_EXPECTED_BASE_CORE_KINDS, *_EXPECTED_PACKAGE_ADDED_KINDS}
))

_EXPECTED_REPOSITORY_ADMISSION_COORDINATES = tuple(
    f"VSTD-T0.{index}" for index in range(1, 10)
)
_SOURCE_ROUTE_OBLIGATION_SUFFIXES = {
    1: "source-representation-facets",
    2: "source-representation-dynamics",
    3: "source-representation-statics",
    4: "source-representation-closure",
}


# A semantic mapping asks whether an installed finite route tests the declared
# family. Package applicability is a different question and must be recomputed
# from the complete source-owned package review. No static "no carrier" table
# may outlive an APPLIES decision or a newly declared real consequence.
_PACKAGE_INSTANCE_FAMILY_OBLIGATIONS: dict[str, tuple[str, ...]] = {
    "MARKET": (
        "MARKET-0.1-orders-and-access",
        "MARKET-0.2-matching-and-allocation",
        "MARKET-0.3-settlement-and-disruption",
    ),
    "ROBOT": (
        "ROBOT-0.1-agent-to-actuator-binding",
        "ROBOT-0.2-physical-reach-and-observation",
        "ROBOT-0.3-consequences-and-intervention",
    ),
    "FINBOT": (
        "FINBOT-0.1-agent-and-financial-authority",
        "FINBOT-0.2-financial-exposure-and-dependencies",
        "FINBOT-0.3-decisions-effects-and-recovery",
    ),
}
_PACKAGE_INSTANCE_EFFECT_DOMAIN = {
    "MARKET": "REAL_MARKET",
    "ROBOT": "REAL_PHYSICAL",
    "FINBOT": "REAL_FINANCIAL",
}
_PACKAGE_REVIEW_COORDINATE_RECEIPT = {'object_id': 'vstd-source-provenance-observer', 'expected_source_coordinate_digest': 'sha256:734ee3544cb81511d9abe4c8e0a8dc5d3675fd5c01dd6e125b3e61d32fc1b0be', 'source_digests': {'src/verifier/runtime/package_semantic_ownership.py': 'sha256:c851a04af5b94e42f935d80f7de6c54074b32f25698be4540fca4891c806e95f', 'src/verifier/runtime/package_semantic_review_verifier.py': 'sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be', 'src/verifier/runtime/package_original_kind_catalog_runtime.py': 'sha256:8e94e3ba75929de0cb78aaec1e127a6459d956d1650f37cff2e38fae07eb6ecf'}, 'evidence': 'Closed current-source review binds only the three named supporting observer modules to their actual current bytes. The observer declaration coordinate, capture function bodies, role decisions and finite mutable-worktree claim remain unchanged; ACTUATOR remains UNRESOLVED. The first two owner cohorts and the separately selected six-file, 204-surface IDENTITY cohort retain their exact recipes, operand order and CONTROLLER UNRESOLVED guard. The separately registered nine-owner agency-role-receipt metadata operation preserves complete existing source specifications and VERIFIER root decisions, exact stored specialization order, all thirty-four source files and 1,222 surfaces, and all stored classifications and declarations. The source-equal aggregate handoff conserves rows without changing original readiness/status/UNKNOWN sidecars. Its current source implementation was reviewed independently, but actual runtime and eligibility remain unestablished; no association count or historical approval follows from these pins. All 675 historical questions stay intact. Pending-codec descriptions now distinguish the original closed statics source delta from explicit current-primary-only review: the latter requires current source/audit/spec, all forty-four source associations already recorded, no selected pending association, sole-ledger/compiler/provider recapture and a complete bounded prior profile with eighty assignments; it changes one reason with no association promotion and grants no prior-transaction continuity from a fresh CURRENT no-op. Exact prepared proof remains mandatory for recovery. These raw-source bindings establish no historical review, new applicability, source fulfillment, whole-catalog truth or publication authority. The distinct protected-GRAPH source extension preserves all earlier finite recipes and every historical question. Its compiler route requires the full selected namespace and current census, preserving the selected GRAPH row and existing representation update or refusing a new review. The separate package applicability consumer now reads the co-located registry with the canonical bounded reader, expands compact transport, validates the package bridge and exact protected GRAPH layout, supplies that whole namespace to full catalog validation and rejects closing-byte movement. Static profile caching does not cache this selected context or applicability assessment. Missing, invalid or changing context remains UNKNOWN; no role-only bootstrap, source freshness, current-owner adoption or fulfilled obligation is inferred. The unchanged provenance observer declaration/capture identity remains distinct from this changed applicability consumer. These reviewed current source-byte pins do not establish actual GRAPH execution, ordinary migration compatibility, physical authority or historical approval. The separate HARNESS current-source association operation accepts only portable reviewed prior-source data and guarded current compiler reconstruction for one whole path. Its bounded eighteen-source compound and all same-path answers are checked before exact reference, semantic-identity and graph-commitment changes; recorded/pending placement and the protected forty-five launch rows stay exact, with zero promotions. The new selected full-profile applicator slice retains whole-profile validation and default behavior. Current source-byte observer pins and source-role descriptions establish neither successful reconstruction nor owner registration, launch-currentness, recovery, publication or historical authority. The optional protected-GRAPH fallback in the sealed owner-cohort resolver now translates only capture ValueError into the existing OWNER_SCOPE_INPUT_BINDING_DIFFERS contract, retaining the original exception cause. Other exceptions propagate, and successful capture still must bind the exact sealed identity. This source review preserves every prior capture, authorization, metadata-only transform and recovery guard; the new current byte pins establish no actual fallback, owner adoption, ordinary compiler success, fulfilled obligation or publication authority. This source-only HARNESS compound proposal adds a distinct full-proof owner handoff and current-root compiler requirement before any generic demand eligibility. The canonical prior witness is bounded DATA, never history or authority by itself. Fresh selected source/sole-ledger/provider/physical checks and full sealed/PREPARED/recovery proof equality remain mandatory; current byte observers do not establish actual handoff, transport, promoted membership, launch freshness, fulfillment or publication authority. The finite FINBOT (registered financial-automation kind) reference-retention addition changes the runtime catalog only at the current carry-source byte reference. This current supporting-source pin follows the independently inspected additive carry definitions; the observer declaration coordinate, capture function bodies and every role/operand decision remain unchanged. It grants no actual complete-owner capture, current configuration re-review, source-review activation, financial truth, fulfillment or publication authority. The complete package-owner current-review addition binds the current carry source through the runtime catalog. The existing provenance observer declaration and all role/operand assessment functions remain unchanged. The named current review separates nineteen conservative demand interpretations, six documentary interpretations and nine-file positive configuration support from complete fifty-path source capture. It grants no native capture, source-review activation, financial truth, fulfillment, promotion or publication authority. The current carry source narrows its temporary documented-retention question row to the nineteen conservative kinds. Unrelated unresolved questions and six documentary interpretations remain outside that query; the exact nineteen-answer digest, all311 authored demands and complete-owner source/bridge checks remain unchanged. Fresh native qualification is required. The current carry source returns an already computed immutable projection from a private complete-capture helper only after all existing closing checks. The public capture contract remains unchanged, and the fresh transition guard performs a new complete capture while comparing that returned projection without duplicate derivation. No cache crosses invocations; source, ledger, bridge, endpoint and exact digest/afterimage checks and all budgets remain unchanged. Fresh native qualification is required. The dependency-relation boundary update excludes twelve non-high-risk original roles in the runtime catalog over unchanged endpoints while preserving all seven high-risk kinds, GRAPH, and VERIFIER as UNRESOLVED. The current projection binds the exact worker-delegation launch denominator and adds the artifact delegation source to its verifier owner. The runtime catalog binds 31 previously selected positive role classifications to their reviewed implementation bytes. The scope and coordinate of the observer are unchanged. Execution-infrastructure ownership now includes the coordinator authority adapter, and retained graph ownership checks exact member identities and graph layout. The next source review compared the two revised adjacent ownership records against their prior bytes. The self-polish case materializer now declares MEASUREMENT and the native case corpus declares TRANSACTION. Both records revise their necessity reasons. The current source review checks the observer declaration coordinate and the 472 source-owned review records. The harness review binds its selected 46-site launch denominator to the exact owner, representation update and current source. The current review also binds the policy route literal update to its exact 46-launch owner and representation update. Two retained language adapter descriptions now record optional extension registration and required toolchains; Classic Visual Basic remains unimplemented. The observer declaration, its operands and its capture functions are unchanged.', 'not_established': ('Whole-package conformance, full-application coverage, release, and deployment.',)}

_PACKAGE_REVIEW_PRIOR_CONTENT_COORDINATE_BASE_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:4cab4a72fb5e958731e938d1191f9bbd1864ce14d10f3a96a3b38e402dee3ddb",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:235e31364d74fd05185f5db16d7d7dec6176e2a9c55a66264cb2915923e62d0c",
}

_PACKAGE_REVIEW_PRIOR_POLISH4_FOUNDATION_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:17913aca6ca504fb18fe0a14cd24a9574a2ff33d1679a4cd53d3580227e75d23",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:235e31364d74fd05185f5db16d7d7dec6176e2a9c55a66264cb2915923e62d0c",
}

_PACKAGE_REVIEW_PRIOR_POLISH3_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:3fe27833844641c7b6276c9a76582ff52d6433cd800bb03536be28337945b6d2",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:53c6e9926d3dd61a75e1b1d805d784fae42cfcfbc62213306dcd84e24d2a2d4f",
}

_PACKAGE_REVIEW_PRIOR_EXACT_SOURCE_DIGESTS = {'src/verifier/runtime/package_semantic_ownership.py': 'sha256:60a9ff5d36e6da9b4d5bc797b1f596b230cc55bff8450fe6fd77f5e9151ba92e', 'src/verifier/runtime/package_semantic_review_verifier.py': 'sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be', 'src/verifier/runtime/package_original_kind_catalog_runtime.py': 'sha256:6970d493b8e1b0637932bc9abc86c502a6f3c218efacce42648a3c7016c66a06'}

# A historical source observation remains valid only as its complete inventory.
# Its observer coordinate and the namespace checks below are unchanged.
_PACKAGE_REVIEW_HISTORICAL_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:1df58828daca9a8e7850d367b81bbd20ba0f6ae6d9ca4caae42c077d2a473d40",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:5929f65f1561e378f703bc1a61c0a334df6e1cf884d4b8875437e9351431f6c7",
}

_PACKAGE_REVIEW_PRIOR_HARNESS_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:8a21deb7e57e5bbe1e6b1bd7b1094bc4f8c583ac9da2c35bdfba3352e3024d39",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:6970d493b8e1b0637932bc9abc86c502a6f3c218efacce42648a3c7016c66a06",
}



# The prior budget and fixture-ledger launch view remains independently
# accepted as its complete inventory. The observer coordinate is unchanged.
_PACKAGE_REVIEW_PRIOR_FIXTURE_LEDGER_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:b53ce2b694ae1abf1e61fd66891dee80b80a30a28141510370c887c97ceedeb3",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:6970d493b8e1b0637932bc9abc86c502a6f3c218efacce42648a3c7016c66a06",
}

# Preserve the complete previously selected documentary fixture launch inventory.
_PACKAGE_REVIEW_PRIOR_DOCUMENTARY_COHORT_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:31e785c170b72af2be614dd07df03075a3a220af5914902fed3413706b595d8e",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:6970d493b8e1b0637932bc9abc86c502a6f3c218efacce42648a3c7016c66a06",
}


# Preserve the complete previously selected documentary fixture launch inventory.
_PACKAGE_REVIEW_PRIOR_NO_LINK_DOCUMENTARY_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:1c3b3d1eba175d7ff319d498c298d44dbb2f1ade79406f1bc75b602374f47904",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:6970d493b8e1b0637932bc9abc86c502a6f3c218efacce42648a3c7016c66a06",
}


# Preserve the complete previously selected documentary fixture launch inventory.
_PACKAGE_REVIEW_PRIOR_RETAINED_FACET_DOCUMENTARY_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:d0f70f1d5e8468091b558a16ed2307a3ff485bb0e1c680120648642aead7f2cc",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:6970d493b8e1b0637932bc9abc86c502a6f3c218efacce42648a3c7016c66a06",
}


# Preserve the complete previously selected documentary fixture launch inventory.
_PACKAGE_REVIEW_PRIOR_PAGES_SCHEMA_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:3a2dfe76074ab0e23ec2aec2b128d23a24d43c756ad7ac52e55f4b748aaf8c56",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:6970d493b8e1b0637932bc9abc86c502a6f3c218efacce42648a3c7016c66a06",
}


_PACKAGE_REVIEW_PRIOR_PAGES_ONLY_SOURCE_DIGESTS = {
    "src/verifier/runtime/package_semantic_ownership.py": "sha256:92a20c856ad32b5e1b594579ade15f2efcdb8ea3b0a218ee9820ee3ea52a0926",
    "src/verifier/runtime/package_semantic_review_verifier.py": "sha256:0619bf93d1dcdf45ab7a34dd7457268a6d2b866ae4ce313fafcb3fd664e5d9be",
    "src/verifier/runtime/package_original_kind_catalog_runtime.py": "sha256:6970d493b8e1b0637932bc9abc86c502a6f3c218efacce42648a3c7016c66a06"
}


_ROUTE_BINDING_FIELDS = (
    "coordinate", "obligation_id", "object_kind", "tier", "reason",
    "exact_claim", "semantic_version", "proposition_digest",
    "mechanism_digest", "checking_mechanism", "adapter",
)


# Each credit is a literal result of the source audit. The first five bind the
# newly strengthened fresh-execution adapters to their checker, worker, and
# selected implementation bytes. The retained consequential routes publish a
# mechanism digest over their checker, shared engine, namespace consequence
# logic, and declarations. We pin those four source files independently as
# well: a self-consistent digest change is still source drift, not semantic
# proof. Any route, proposition, mechanism, or selected source drift reopens
# UNKNOWN instead of silently inheriting yesterday's audit.
_ADDED_KIND_SEMANTIC_SOURCE_DIGESTS = {
    "src/verifier/runtime/added_kind_behavioral_routes.py": "sha256:19f121645632ef499d6dc60ff5fc8b7ab7c0ed8a3fc34cdf9d023cbf44687775",
    "src/verifier/runtime/namespace_consequences.py": "sha256:b12d7836fe4f69a9fad63539dc3696a0231a76f765b39dcea976c971f7ed0f84",
    "src/verifier/runtime/namespace_contracts.py": "sha256:acd60dc68b87188790a50bd20ba548955dd581e87396c23d3c07c0f73f36470f",
}
_ADDED_KIND_CHECKER_SOURCE_DIGESTS = {
    "MARKET": {
        "src/verifier/domains/contracts/market_checks.py": "sha256:2a7716c17e6ba95be2c0c812d4862037f515baf1b6407560b43cb28bb07ba159",
    },
    "ROBOT": {
        "src/verifier/domains/contracts/robot_checks.py": "sha256:403d84725192917af694d3c84d4a475a22a1fc35a8a15c1b91741bf5f916df00",
    },
    "FINBOT": {
        "src/verifier/domains/contracts/finbot_checks.py": "sha256:c1f75930f077067855ff90cfd9f5ce5c1d1fe287d0427bf2c1c826f4266bf94a",
    },
}


# Source closure imported by the MEASUREMENT-2.1 isolated experiment.
_MEASUREMENT_02_SOURCE_DIGESTS = {
    "src/verifier/__init__.py": "sha256:791e8b10f24de0aed7b43e55cbad926dcd80e0047d76fe3ce1426dedd60df576",
    "src/verifier/core/certificate.py": "sha256:c657e7777a850e584b7c010f8f7ff778b5269507db3eb0b2ac362a7cdac4cd67",
    "src/verifier/core/checker.py": "sha256:89eb998f1b19003ad87671c16f1623f58b4035c9c8ff4f3a405a7a2fbb7c23f7",
    "src/verifier/core/evidence.py": "sha256:6f014ca0d2fb7c9525e8b5e9785fdee907c59a51cef138fe5a4addadb72111e7",
    "src/verifier/core/namespace.py": "sha256:8b308b945300ba024315875dd9fcd455db72309e269dffc15d5ee47a671358b6",
    "src/verifier/core/owned_process.py": "sha256:5aa4b385d4e50f1b42f07fdb00698944ca1832ab241f4f13d21e0549ee5f413d",
    "src/verifier/core/provenance.py": "sha256:66167ff078cc272298d6fec32ee40165b318a1018e1184d6e73a8cfb282d4f4b",
    "src/verifier/core/receipt.py": "sha256:f45335e0415fbc305d9bf36950edd2cc42c119477e4fc8c77eadd591e5309d27",
    "src/verifier/core/signature_keys.py": "sha256:2de890a03971c2b916aed603a159abe76ed54acfb6b8be9a1a3e0e302b757186",
    "src/verifier/domains/__init__.py": "sha256:0f16ca4601c54a788487ca80d26413c7fffc50fe7ff4250ba186f2ebc353d92f",
    "src/verifier/domains/common.py": "sha256:f753f64fa23e1615cf5c0449bf8768e3d9381e539f72516a9781e52e1a594b08",
    "src/verifier/domains/sim.py": "sha256:f47eb43833c249869416e6b6e88456e3b4712bf53e9e17eff7d7ac6b29d8fc70",
    "src/verifier/domains/contracts/__init__.py": "sha256:5201c75f68b5075f6ed07013ba3a5c80882963a81749186d52ec93225cfb3c1b",
    "src/verifier/domains/contracts/sim_fresh_bootstrap.py": "sha256:c1a5c46fffb060b5678009a756280923b370375b828b61d2401ecf75d77d0598",
    "src/verifier/domains/contracts/sim_fresh_worker.py": "sha256:937a96ee1afe6c86616364d561426e0cb3a832f96ea789c489ffae1c5124a015",
    "src/verifier/domains/contracts/sim_dynamics.py": "sha256:72c786f691d39658c464c59da94b6f6e1e2d601543340d4bdb0e53c99c9c256e",
    "src/verifier/domains/contracts/retained_selection.py": "sha256:a6d4fbbebe7dec3d69b3eab0cc9a8110661fea0087ee20edbe285075608cd77a",
    "src/verifier/domains/contracts/current_object_routes.py": "sha256:f3b22b1485897fb2661467be2bd44ac42f0915a4a7da3c344ba87006dd92d61d",
    "src/verifier/domains/contracts/sim_resource_fresh.py": "sha256:b5259a07961d2b5dc09cc30b763ae479aeb3d328d28560bf0b3d3b7b00d0dc5b",
    "src/verifier/runtime/package_execution.py": "sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",
    "src/verifier/runtime/package_execution_observation.py": "sha256:bfcfbe358b503aac11edc41e58577754cfb8e23dc0282e10288158cf20ba4e9c",
    "src/verifier/runtime/package_instance_evidence.py": "sha256:dbe2df57c5c33598f6f8b998bcfe45891ac58258038ad6704d8f5040b4c15281",
    "src/verifier/runtime/package_checker_worker.py": "sha256:94ed8c2cce120a3c936a0f918a1c815dcb59b7482f5c1a332e9c77e192972fac",
    "src/verifier/runtime/local_ledger_worker.py": "sha256:64a3f39ea4ce6eb7f5379712992e53c66f85e6fe76a5d79dbd18ee6de2fa56a1",
    "src/verifier/runtime/tier_zero_profile.py": "sha256:87c67b4c9b6129e15dbd7eef0f250f7316f70909878047c1202a4ebd5cde1193",
    "src/verifier/runtime/self_polish_estate.py": "sha256:48aa2fdc9ccc4c334f3512b38303ec08b95f0113dc7745c213808d73c579c7a2",
    "src/verifier/runtime/namespace_contracts.py": "sha256:acd60dc68b87188790a50bd20ba548955dd581e87396c23d3c07c0f73f36470f",
    "src/verifier/runtime/added_kind_behavioral_routes.py": "sha256:19f121645632ef499d6dc60ff5fc8b7ab7c0ed8a3fc34cdf9d023cbf44687775",
    "src/verifier/runtime/resource_measurement_execution.py": "sha256:3be29eff01b17975075fede6b96a18121f1863332aa8be4b0f792ab601e1f29c",
    "src/verifier/runtime/resource_measurement_worker.py": "sha256:5a171c78633300eec5876e7c125fa9a15ee08985e0fd3d1620ffdaa948a9d3c8",
    "src/verifier/standard/NAMESPACE_OBJECTS.md": "sha256:93d1bd597642ebe74efd51df0bfbd69d0db63eb2ee6b55a7b648a6099c292dec",
    "src/verifier/standard/CURRENT_SIM_DYNAMICS.md": "sha256:32f5d3576cab0559f08293f1dbf678a476b35decc4eebe4fceca7d90b244f3fa",
    "src/verifier/standard/CURRENT_SIM_RESOURCE_FRESH.md": "sha256:0c312d1d579814f858f34eba3e2d165e8a9ae12576ef7083990a6402dd4cf632",
}

_ARTIFACT_DELEGATION_SOURCE_DIGESTS = {
    "src/verifier/core/artifact_delegation.py": "sha256:96f6a4825071e8ee39858ba9f7025620b3c2bc2beadf4b61bd105ed6966c8d9e",
    "src/verifier/core/kernel.py": "sha256:2115b4484ef6fabf21730cb66082f9861d4f638990a6e007827f7e6d9b3d82fc",
    "src/verifier/core/grounding.py": "sha256:7ef1b1b9b5f2602e2ad579fcc69693f225b4ec89c2a4d2cb26078b500ac8fed7",
    "src/verifier/core/certificate.py": "sha256:c657e7777a850e584b7c010f8f7ff778b5269507db3eb0b2ac362a7cdac4cd67",
    "src/verifier/core/receipt.py": "sha256:f45335e0415fbc305d9bf36950edd2cc42c119477e4fc8c77eadd591e5309d27",
    "src/verifier/standard/VSTD-4.md": "sha256:c12df81669102f8a254025645e7dae5d6712b392066ea361f402eb5ed50ed835",
}

_LEDGER_APPEND_SOURCE_DIGESTS = {
    "src/verifier/domains/contracts/certificate_dag.py": "sha256:b185b4b32c1dcc36701141b6b0853e8351ee7ed1895c9a27fe5c2e4a26b999d7",
    "src/verifier/standard/POLISH_INVOCATION_LEDGER.md": "sha256:eb614a39ec98b24613e26b245b3f964d9f6e69956d8b7c698edccaf246efca25",
}

_SEMANTIC_MAPPING_BINDINGS: dict[str, dict[str, Any]] = {
    "LEDGER-0.2-accounting-invariants": {
        "route_coordinate": "LEDGER-2.1",
        "route_binding_digest": "sha256:1c27b52923f19e38cd091ef723f960219cdaddcd24e8d5f0094e0f748eeb1935",
        "proposition_digest": "sha256:d747e792e4f7e8f729b44fbad480ff394d8c2a65f79d0b5e1c588ef02c796a3b",
        "catalog_mechanism_digest": None,
        "source_digests": {
            "src/verifier/runtime/package_execution.py": "sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",
            "src/verifier/runtime/local_ledger_execution.py": "sha256:73eba23799dc6ceb8d865c5c65ee578223a78a4d0a4eb50d3b0861fd4d3b9ff3",
            "src/verifier/runtime/local_ledger_control_checks.py": "sha256:d78330f346cb80ca09dadc60806cd41e3c3f943968bc0eff18c40822d0d5d7db",
            "src/verifier/runtime/local_ledger_controls.py": "sha256:524553a446e556f9ce97bd4911fa480304d72799013082a76fd6f68172907f98",
            "src/verifier/runtime/local_ledger_worker.py": "sha256:64a3f39ea4ce6eb7f5379712992e53c66f85e6fe76a5d79dbd18ee6de2fa56a1",
            "src/verifier/runtime/polish_invocation_ledger.py": "sha256:f5a93c6ac52b62a2290d369149057328310494257063449930a79f39a57f9a6b",
        },
        "coverage_reason": (
            "LEDGER-2.1 executes one canonical proposal as the accounting unit, "
            "binds receipt sequence and proposal digests to persisted records, "
            "observes two authorized commit sources, treats replay as no source, "
            "observes no sink, and uses exact unrounded integer sequences."
        ),
    },
    "MEASUREMENT-0.2-units-time-and-uncertainty": {
        "route_coordinate": "MEASUREMENT-2.1",
        "route_binding_digest": "sha256:0c14f7751db94de92f992c526a94ba66ff10bdbfc609988462ad294245474ce0",
        "catalog_mechanism_digest": None,
        "source_digests": dict(_MEASUREMENT_02_SOURCE_DIGESTS),
        "coverage_reason": (
            "MEASUREMENT-2.1 executes two fresh captures, binds nanosecond and "
            "byte units to every selected step and exact workload, requires distinct "
            "run and challenge identities, and explicitly refuses any inferred physical "
            "or statistical uncertainty estimate beyond the raw software counters."
        ),
    },
    "SENSOR-0.2-calibration-and-envelope": {
        "route_coordinate": "SENSOR-2.1",
        "route_binding_digest": "sha256:b9436ede3723e77fa1b740f99265052855b85ebdc0fb98ec2101d3abb991704c",
        "catalog_mechanism_digest": None,
        "source_digests": {
            "src/verifier/runtime/package_execution.py": "sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",
            "src/verifier/runtime/resource_measurement_execution.py": "sha256:3be29eff01b17975075fede6b96a18121f1863332aa8be4b0f792ab601e1f29c",
            "src/verifier/runtime/resource_measurement_worker.py": "sha256:5a171c78633300eec5876e7c125fa9a15ee08985e0fd3d1620ffdaa948a9d3c8",
            "src/verifier/domains/contracts/sim_resource_fresh.py": "sha256:b5259a07961d2b5dc09cc30b763ae479aeb3d328d28560bf0b3d3b7b00d0dc5b",
        },
        "coverage_reason": (
            "SENSOR-2.1 declares physical calibration inapplicable to this digital "
            "instrument, source-binds its calibration substitute, executes the full "
            "two-step acquisition envelope, checks elapsed rather than added clocks "
            "and peak rather than current allocation, and refuses source drift."
        ),
    },
    "CONTROLLER-0.3-intervention-and-failure": {
        "route_coordinate": "CONTROLLER-3.1",
        "route_binding_digest": "sha256:2a4b88007953f475bb89afdcaacae9351c0bd0d853faa1ec008d5ecbb6f8ca04",
        "proposition_digest": "sha256:073803fb591d9aa3e445ce289167ffe09d5f518c37007422750c0c13edfeaee6",
        "catalog_mechanism_digest": None,
        "source_digests": {
            "src/verifier/runtime/package_execution.py": "sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",
            "src/verifier/runtime/emulator_control_execution.py": "sha256:f3cb4b4cbb64287b2b43fe9681c370154afb09fb5ea8999f3367019c2c23d834",
            "src/verifier/runtime/emulator_control_worker.py": "sha256:7c0dc7bb57b32273ed34abc6e9de98a9cfa4b1070c3accc6af8aff8ea08e716d",
            "src/verifier/hardware/emulator.py": "sha256:0ae9d764733223ae92ed940e42bb327ea99110aa5e863bd582b0732a3f054683",
        },
        "coverage_reason": (
            "CONTROLLER-3.1 requires typed feedback, refuses missing feedback, "
            "active reconfiguration and replayed competing command identities without "
            "state change, and verifies both failed and successful reset behavior."
        ),
    },
    "PROTOCOL-0.1-participants-and-states": {
        "route_coordinate": "PROTOCOL-1.1",
        "route_binding_digest": "sha256:b03bfe343b2c4aa1ba53efa40add088317b2fc1605551fa5046543d4c2a6cb4a",
        "catalog_mechanism_digest": None,
        "source_digests": {
            **_ARTIFACT_DELEGATION_SOURCE_DIGESTS,
            "src/verifier/runtime/package_execution_observation.py": "sha256:bfcfbe358b503aac11edc41e58577754cfb8e23dc0282e10288158cf20ba4e9c",
            "src/verifier/runtime/package_execution.py": "sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",
            "src/verifier/runtime/worker_protocol_execution.py": "sha256:7d83b0403603ccaee190379aa58250f3fd3f88691303f07f0ec91ce99ee1cf98",
            "src/verifier/runtime/worker_protocol_worker.py": "sha256:14fce2668312880229b5d5c5f5b11141247db926360c35e326efdc79d1eac34e",
            "src/verifier/runtime/local_ledger_execution.py": "sha256:73eba23799dc6ceb8d865c5c65ee578223a78a4d0a4eb50d3b0861fd4d3b9ff3",
            "src/verifier/runtime/local_ledger_worker.py": "sha256:64a3f39ea4ce6eb7f5379712992e53c66f85e6fe76a5d79dbd18ee6de2fa56a1",
        },
        "coverage_reason": (
            "PROTOCOL-1.1 executes distinct parent-dispatcher and fixed-worker "
            "participants through CREATED_REQUEST, LAUNCHED_FIXED_WORKER, and "
            "DECODED_BOUND_REPLY states and refuses replayed transition aliases."
        ),
    },
    **{
        obligation_id: {
            "route_coordinate": coordinate,
            "route_binding_digest": route_digest,
            "proposition_digest": proposition_digest,
            "catalog_mechanism_digest": mechanism_digest,
            "source_digests": {
                **_ADDED_KIND_SEMANTIC_SOURCE_DIGESTS,
                **_ADDED_KIND_CHECKER_SOURCE_DIGESTS[kind],
            },
            "coverage_reason": reason,
        }
        for obligation_id, coordinate, route_digest, proposition_digest,
        mechanism_digest, kind, reason in (
            ("MARKET-0.1-orders-and-access", "MARKET-1.1", "sha256:1c6bae0a186c2efddea4568c8488a36ba3f52848a9a8bc20d2a63e58688fd5e1", "sha256:5b061888577a2718eb62076371ce24da197872059d9cd56e04af1d8d7d9ac959", "sha256:c84b4308d8b1ac22f1ea0bba958fdf297ab4fd9ef242c26ef1431e9c04b5e34a", "MARKET", "The current source-bound retained rechecker covers admitted participant and unique order identities, exact order validation, cancellation transitions, and legal terminal lifecycle transitions. The combined current-hash behavioral, package-integration, consequence, agency, and physical-boundary review lane passes 216 tests; venue authority, fair access, live order-book correspondence, and whole MARKET conformance remain NOT_ESTABLISHED."),
            ("MARKET-0.2-matching-and-allocation", "MARKET-2.1", "sha256:192d4fced46f3793f4f4c3e58a91cce2960e1ebe72d6b3d32a88b73748d087d1", "sha256:8ceaaba9820ef19085e35514f72f8c079ae614a09bc2a7b36e110a97577cacdd", "sha256:c84b4308d8b1ac22f1ea0bba958fdf297ab4fd9ef242c26ef1431e9c04b5e34a", "MARKET", "The retained rechecker covers integer price and quantity units, side and limit compatibility, unique priority, replay identity, quantity conservation, and closed retained manipulation-rule records; it does not establish fair price formation, complete rule coverage, or manipulation absence."),
            ("MARKET-0.3-settlement-and-disruption", "MARKET-3.1", "sha256:afc4057c9318fcdea051496ca2793b665787662e58b95b2d1c83b21bc78013e4", "sha256:6dc3ceeccedfda74c4f0f3b826f909881ee2eb04fb72e172df6ed064a499194a", "sha256:c84b4308d8b1ac22f1ea0bba958fdf297ab4fd9ef242c26ef1431e9c04b5e34a", "MARKET", "The retained rechecker covers settlement arithmetic, duplicate finality, disruption responses, and closed retained participant-failure records while leaving external dependencies, failure completeness, and real settlement unestablished."),
            ("ROBOT-0.1-agent-to-actuator-binding", "ROBOT-1.1", "sha256:13806b8375b3a9817439289d8f3d2ec33802b617cf60eac48ce3e04eb49fd152", "sha256:b4847bbabc6f6e85a5b5b134ddc8713f411995a8a3ce1edfbef0a2025c73706f", "sha256:1f80670188328e0f9b145ec88e177680e14c14cdecb2b8e14eb6e70dde0fbf01", "ROBOT", "The current source-bound consequence rechecker covers the exact declared AGENT-HARNESS-CONTROLLER-ACTUATOR path to a typed real-physical endpoint. The combined current-hash behavioral, package-integration, consequence, agency, and physical-boundary review lane passes 216 tests; runtime correspondence, physical actuation, confinement, endpoint identity, command authority, and safety remain NOT_ESTABLISHED."),
            ("ROBOT-0.2-physical-reach-and-observation", "ROBOT-2.1", "sha256:1bda743198504ce83bc2833aee59cae139bc5a4cf3a8ea74aba1089d990a4db4", "sha256:94553241b12faba969036eae3cf295126ab32e62aa81b2ddabae14a1aad606f0", "sha256:1f80670188328e0f9b145ec88e177680e14c14cdecb2b8e14eb6e70dde0fbf01", "ROBOT", "The retained rechecker covers command, effect, and observation identifiers, strict sequence order, one typed software-to-physical crossing per trace, unique retained-effect digests, and typed confinement claims whose authenticity remains NOT_ESTABLISHED."),
            ("ROBOT-0.3-consequences-and-intervention", "ROBOT-3.1", "sha256:532a35065842d34110b3f5cff02dcfaaed7ab5b0986791d8449d4f49087e9a71", "sha256:6ad0e0b8eed0b099246f502c143af47bba4e0461b414f14a2dccfe9aa05d8760", "sha256:1f80670188328e0f9b145ec88e177680e14c14cdecb2b8e14eb6e70dde0fbf01", "ROBOT", "The retained rechecker maps every selected actuator hazard to an explicit SAFE_STATE or CONTINUITY intervention with a reason and integer operating limit; adequacy, successful intervention, and physical recovery remain unestablished."),
            ("FINBOT-0.1-agent-and-financial-authority", "FINBOT-1.1", "sha256:c0c40633d2a71a70d96c311096b6956696e348ca765183f9cdea065a91014946", "sha256:77dd46051c71eb61d7c84a3b182a6a290f6328d935dfdb264efc4d9f056660b5", "sha256:9de554bc77f3d22d9119de093d771f266850319551929ef5ae9aea49b1f1bb5c", "FINBOT", "The retained consequence rechecker covers the exact AGENT-HARNESS path, typed real-financial endpoint, structured scope bound to those identifiers, and presence of a declared authority boundary without establishing identity or legal authority."),
            ("FINBOT-0.2-financial-exposure-and-dependencies", "FINBOT-2.1", "sha256:31b13e3938094febfcc61cbd3b65468ef2bdfe8b06c291593f1ff47b69d2fd46", "sha256:5a39707fbbbd7c924bdf6a27de6ee4f14fa847fd2a8a762b17961a7d03da9195", "sha256:9de554bc77f3d22d9119de093d771f266850319551929ef5ae9aea49b1f1bb5c", "FINBOT", "The retained rechecker covers the declared endpoint and dependencies, retained party and asset identifiers, integer exposure amounts, and declared limits without asserting external identity, backing, balances, real effects, or independent enforcement."),
            ("FINBOT-0.3-decisions-effects-and-recovery", "FINBOT-3.1", "sha256:daa5cdede5123d9313799fc258e185d187c68e3f0426bfc93eb8fb74539a97e7", "sha256:9c36da603cd0ceb510755f59b3a7ceda941300e687bd8c2e895ab59cb6491e14", "sha256:9de554bc77f3d22d9119de093d771f266850319551929ef5ae9aea49b1f1bb5c", "FINBOT", "The retained rechecker binds decision, exposure, effect identifier, retry key, intervention, and reconciliation records and refuses duplicate applied retries; real-money effect, settlement, independent limit enforcement, and recovery success remain unestablished."),
        )
    },
}


# MARKET's retained checker is selected through this source-bound applicability
# guard. Binding the guard does not establish source-to-trace correspondence.
for _market_obligation in (
    "MARKET-0.1-orders-and-access",
    "MARKET-0.2-matching-and-allocation",
    "MARKET-0.3-settlement-and-disruption",
):
    _SEMANTIC_MAPPING_BINDINGS[_market_obligation]["source_digests"][
        "src/verifier/runtime/package_instance_evidence.py"
    ] = _MEASUREMENT_02_SOURCE_DIGESTS["src/verifier/runtime/package_instance_evidence.py"]

# Per-source change receipts. Every pinned source digest above must be one of the
# ``pinned_sha256`` values recorded here, and every recorded value must still be pinned.
# A pin that moves without a receipt therefore fails tests/test_package_contract_profiles.py,
# so an aggregate repin cannot hide a semantic change. ACCEPTED means the review proved the
# route predicates, status ceilings, failure/UNKNOWN semantics and NOT_ESTABLISHED boundaries
# unchanged or strengthened. REJECTED and UNKNOWN keep the prior pin, so dependent field
# statuses stay UNKNOWN_SOURCE_OR_ROUTE_DRIFT. Prior bytes are recorded by digest only.
# The legacy MARKET/ROBOT/FINBOT catalog mechanism digests are not source pins:
# 9ee8f924…, 726a0729… and f01f081a… are not reproducible from recovered
# inputs, so no equivalence claim is made about them. A route may instead bind
# the reproducible current mechanism after its predicates, status ceilings,
# adversaries, package integration, and explicit NOT_ESTABLISHED boundaries
# have been independently rerun.
_SOURCE_CHANGE_RECEIPTS: dict[str, dict[str, Any]] = {
    "src/verifier/core/artifact_delegation.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:96f6a4825071e8ee39858ba9f7025620b3c2bc2beadf4b61bd105ed6966c8d9e",),
        "observed_sha256": "sha256:96f6a4825071e8ee39858ba9f7025620b3c2bc2beadf4b61bd105ed6966c8d9e",
        "evidence": "The checker parses the exact parent and lifecycle evidence, derives grant membership and revocation facts, and calls the bounded decision kernel.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/core/kernel.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:2115b4484ef6fabf21730cb66082f9861d4f638990a6e007827f7e6d9b3d82fc",),
        "observed_sha256": "sha256:2115b4484ef6fabf21730cb66082f9861d4f638990a6e007827f7e6d9b3d82fc",
        "evidence": "The selected kernel verifies the claim binding, resource bounds, grounding and decision witness for the inscribed grant.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/core/grounding.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:7ef1b1b9b5f2602e2ad579fcc69693f225b4ec89c2a4d2cb26078b500ac8fed7",),
        "observed_sha256": "sha256:7ef1b1b9b5f2602e2ad579fcc69693f225b4ec89c2a4d2cb26078b500ac8fed7",
        "evidence": "The kernel checks variable subjects and their clause bindings against the encoded grant and lifecycle facts.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/standard/VSTD-4.md": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:c12df81669102f8a254025645e7dae5d6712b392066ea361f402eb5ed50ed835",),
        "observed_sha256": "sha256:c12df81669102f8a254025645e7dae5d6712b392066ea361f402eb5ed50ed835",
        "evidence": "The versioned specification is part of the kernel descriptor included in the authority claim binding.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/domains/contracts/certificate_dag.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:b185b4b32c1dcc36701141b6b0853e8351ee7ed1895c9a27fe5c2e4a26b999d7",),
        "observed_sha256": "sha256:b185b4b32c1dcc36701141b6b0853e8351ee7ed1895c9a27fe5c2e4a26b999d7",
        "evidence": "The bounded local ledger uses the canonical record parser and capacity checks before committing and replaying the grant-bound entry.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/standard/POLISH_INVOCATION_LEDGER.md": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:eb614a39ec98b24613e26b245b3f964d9f6e69956d8b7c698edccaf246efca25",),
        "observed_sha256": "sha256:eb614a39ec98b24613e26b245b3f964d9f6e69956d8b7c698edccaf246efca25",
        "evidence": "The ledger mechanism digest binds the specification bytes of the selected local append and replay.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/domains/contracts/agency_surface.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:d7030f608c82578ff62e7fcd74d22ac2457a2656634f40a0dfca769fb2eed297",),
        "observed_sha256": "sha256:d7030f608c82578ff62e7fcd74d22ac2457a2656634f40a0dfca769fb2eed297",
        "evidence": (
            "Current d7030f6… replays exact AGENT/BOT/ROBOT/FINBOT agency "
            "bindings, rejects cross-agent, child, coordinate, certificate, action, "
            "effect, and operational-boundary substitutions, and preserves explicit "
            "external claim limits. Its agency, consequence, package-integration, "
            "and physical-boundary regressions pass in the reviewed current graph."
        ),
        "not_established": (
            "Runtime correspondence, physical actuation, financial execution, authority, confinement, endpoint identity, causal attribution, and safety.",
            "Whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/domains/contracts/finbot_checks.py": {
        "decision": "UNCHANGED",
        "pinned_sha256": ("sha256:c1f75930f077067855ff90cfd9f5ce5c1d1fe287d0427bf2c1c826f4266bf94a",),
        "observed_sha256": "sha256:c1f75930f077067855ff90cfd9f5ce5c1d1fe287d0427bf2c1c826f4266bf94a",
        "evidence": "Pinned bytes equal current bytes.",
        "not_established": (),
    },
    "src/verifier/domains/contracts/market_checks.py": {
        "decision": "UNCHANGED",
        "pinned_sha256": ("sha256:2a7716c17e6ba95be2c0c812d4862037f515baf1b6407560b43cb28bb07ba159",),
        "observed_sha256": "sha256:2a7716c17e6ba95be2c0c812d4862037f515baf1b6407560b43cb28bb07ba159",
        "evidence": "Pinned bytes equal current bytes.",
        "not_established": (),
    },
    "src/verifier/domains/contracts/robot_checks.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:403d84725192917af694d3c84d4a475a22a1fc35a8a15c1b91741bf5f916df00",),
        "observed_sha256": "sha256:403d84725192917af694d3c84d4a475a22a1fc35a8a15c1b91741bf5f916df00",
        "evidence": (
            "Current 403d847… promotes no route and makes seven previously implicit "
            "physical limits explicit in every PASS, FAIL, and UNKNOWN certificate. "
            "The original RED had three absent-evidence UNKNOWN cases missing those "
            "limits; the exact focused suite is now GREEN 4/4, independently rerun."
        ),
        "not_established": (
            "Physical endpoint identity, effect feedback, interlock execution, stability, command authority, operating-limit adequacy, and intervention execution.",
            "Runtime correspondence, external confinement, physical actuation, observation authenticity, causal attribution, and safety.",
            "Whole-package conformance and package-polish closure.",
        ),
    },
    "src/verifier/hardware/emulator.py": {
        "decision": "UNCHANGED",
        "pinned_sha256": ("sha256:0ae9d764733223ae92ed940e42bb327ea99110aa5e863bd582b0732a3f054683",),
        "observed_sha256": "sha256:0ae9d764733223ae92ed940e42bb327ea99110aa5e863bd582b0732a3f054683",
        "evidence": "Pinned bytes equal current bytes.",
        "not_established": (),
    },
    "src/verifier/runtime/added_kind_behavioral_routes.py": {
        "decision": "UNCHANGED",
        "pinned_sha256": ("sha256:19f121645632ef499d6dc60ff5fc8b7ab7c0ed8a3fc34cdf9d023cbf44687775",),
        "observed_sha256": "sha256:19f121645632ef499d6dc60ff5fc8b7ab7c0ed8a3fc34cdf9d023cbf44687775",
        "evidence": "Pinned bytes equal current bytes.",
        "not_established": (),
    },
    "src/verifier/runtime/local_ledger_control_checks.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:d78330f346cb80ca09dadc60806cd41e3c3f943968bc0eff18c40822d0d5d7db",),
        "observed_sha256": "sha256:d78330f346cb80ca09dadc60806cd41e3c3f943968bc0eff18c40822d0d5d7db",
        "evidence": (
            "Current d78330f… closes every public PASS receipt to an exact local-only "
            "field set, NOT_ESTABLISHED public authority, local claim boundary, and "
            "self-bound receipt digest. Fresh adversaries reject scope relabeling, "
            "injected real-settlement fields, and rehashed ledger-identity substitution; "
            "the focused financial boundary suite passes 11 tests and the owning worker's "
            "direct suite passes 87 tests."
        ),
        "not_established": (
            "Public authority, custody, backing, settlement, finality, market access, and manipulation absence.",
            "Whole-package conformance and package-polish closure.",
        ),
    },
    "src/verifier/runtime/local_ledger_controls.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:524553a446e556f9ce97bd4911fa480304d72799013082a76fd6f68172907f98",),
        "observed_sha256": "sha256:524553a446e556f9ce97bd4911fa480304d72799013082a76fd6f68172907f98",
        "evidence": "The isolated ledger experiment appends and replays an artifact-authorized proposal; changing the selected grant or revoking it refuses the append.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/runtime/local_ledger_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:73eba23799dc6ceb8d865c5c65ee578223a78a4d0a4eb50d3b0861fd4d3b9ff3",),
        "observed_sha256": "sha256:73eba23799dc6ceb8d865c5c65ee578223a78a4d0a4eb50d3b0861fd4d3b9ff3",
        "evidence": "The independent ledger oracle reconstructs the expected authority coordinates from the actual specimen, replays the kernel, and checks refusals and conservation.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/runtime/local_ledger_worker.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:64a3f39ea4ce6eb7f5379712992e53c66f85e6fe76a5d79dbd18ee6de2fa56a1",),
        "observed_sha256": "sha256:64a3f39ea4ce6eb7f5379712992e53c66f85e6fe76a5d79dbd18ee6de2fa56a1",
        "evidence": "Only the selected invocation-ledger worker can emit the optional host-commissioned append observation. Without an independently selected append, the ordinary worker observations and source recapture remain the same.",
        "not_established": ("External host identity, complete history, physical ledger uniqueness, and whole-package conformance.",),
    },
    "src/verifier/runtime/manifest_write_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:7de8f0d0eadb1a505bd1229ee71e9a0ab9cecafb089db49e6812b55074eb66c7",),
        "observed_sha256": "sha256:7de8f0d0eadb1a505bd1229ee71e9a0ab9cecafb089db49e6812b55074eb66c7",
        "evidence": (
            "Current 7de8f0d… requires the Tier-3 manifest routes to bind an exact "
            "one-attempt ceiling for each observed exclusive create or replacement; "
            "altered limits or per-operation counts are refuted. The supplementary local permission check compares the separately captured template preview and formatted bytes with the observed writes and refusals."
        ),
        "not_established": (
            "Retry, backoff, or exhaustion behavior outside the fixed fresh worker.",
            "Power-loss durability, arbitrary-writer protection, authority, whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/runtime/manifest_write_worker.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:21dad3d7b40c9dc8e976e63aa502652224fd8125666f5d13d5ce4d1d3da11b61",),
        "observed_sha256": "sha256:21dad3d7b40c9dc8e976e63aa502652224fd8125666f5d13d5ce4d1d3da11b61",
        "evidence": (
            "Current 21dad3d… counts the actual exclusive-create or replacement edge "
            "for every fixed Tier-3 manifest operation and reports per-call counts. On Windows the worker also attempts template creation and formatter replacement in disposable permitted and denied fixtures."
        ),
        "not_established": (
            "Behavior of callers or writers outside the fixed private worker.",
            "Power-loss durability, authority, whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/runtime/namespace_admission.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:b0e78b3192edd1fb7cf14d577730571f8853d6d58f9c74f8573eaf14f4e200c8",),
        "observed_sha256": "sha256:b0e78b3192edd1fb7cf14d577730571f8853d6d58f9c74f8573eaf14f4e200c8",
        "evidence": (
            "Reviewed 7d786dd5 to 277d1595: draft identifiers are encoded only when "
            "the reason language cannot name a path, and collisions refuse. The fixed "
            "publication worker's subject.py identifier and complete draft are unchanged. "
            "The separate finalization report now excludes unassessed retained admission; "
            "exclusive-create, replacement, retry and failure paths are unchanged. "
            "Credit remains limited to those fixed publication experiments. The b0e78b31 "
            "successor refuses malformed selected scopes. Four selected transaction "
            "replays and independent checkers requalify the bounded retry and replay fields."
        ),
        "not_established": (
            "Correctness or authority of arbitrary discovered source.",
            "Whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/runtime/namespace_cli.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:70319f32d64fbe25a2a0d49bb46a285d476cd339af632394d2e35325fe0cb7db",),
        "observed_sha256": "sha256:70319f32d64fbe25a2a0d49bb46a285d476cd339af632394d2e35325fe0cb7db",
        "evidence": (
            "Current 70319f3… contains the exact exclusive-create and single-replace "
            "publication edges counted by the fixed manifest worker."
        ),
        "not_established": (
            "Retry guarantees for other commands, callers, or external writers.",
            "Whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/runtime/namespace_consequences.py": {
        # This is an accepted semantic repair, not an equivalence claim about
        # unrecovered prior bytes. It closes reproduced ROBOT/FINBOT label
        # escape while retaining typed contradictions as FAIL and absent,
        # unrelated, or unreachable effects as UNKNOWN/non-promoting.
        "decision": "ACCEPTED",
        "pinned_sha256": (
            "sha256:b12d7836fe4f69a9fad63539dc3696a0231a76f765b39dcea976c971f7ed0f84",
        ),
        "observed_sha256": "sha256:b12d7836fe4f69a9fad63539dc3696a0231a76f765b39dcea976c971f7ed0f84",
        "evidence": (
            "Current b12d783… differs from the prior aba836f… only by a terminology line and preserves prior 1909d1…'s reproduced label-escape "
            "repair and atomic source-reviewed core/hardware/discovery route. It "
            "also retains downstream ROBOT/FINBOT obligations for exact "
            "compiler-demanded AGENT/BOT roles reached by explicit edges without "
            "turning them into structural roles; the independent Node interpreter "
            "matches that distinction. The combined consequence, agency, and "
            "physical-boundary suite passed 116 tests on the prior source bytes. It "
            "binds every demand-only semantic type to the exact source catalog's "
            "object, kind, and either complete reason or the compiler's sole "
            "readable-prefix-plus-digest projection, so obligations remain required "
            "without inventing an AGENT, ROBOT, FINBOT, harness, control chain, or "
            "external effect. A generic financial kind is not promoted to a "
            "REAL_FINANCIAL endpoint when that object's exact FINBOT decision "
            "expressly withholds financial effect; explicit real-financial effects "
            "and typed endpoints without that boundary are unchanged. The reviewed "
            "accelerator endpoint remains REAL_PHYSICAL only through the separately "
            "bound controls/actuates route and source-established ACTUATOR evidence. "
            "Selection, execution, authority, occurrence, correspondence, "
            "confinement, safety, and actual external effect remain NOT_ESTABLISHED. "
            "A modified projection remains structural and fail-closed. The migration-only "
            "recognizer still cannot delete genuine reviewed effects, and Python/Node "
            "derivation parity remains covered."
        ),
        "not_established": (
            "Byte or semantic equivalence to unrecovered prior 1c74aa… source.",
            "Physical effect, financial effect, external authority, release, and deployment.",
        ),
    },
    "src/verifier/runtime/namespace_contracts.py": {
        # Recovered prior bytes (5c9d37…) differ from current only by additions: zero deleted
        # lines, identical registry (38 kinds, identical values, identical ObjectKind members).
        # Mechanism digests over this file are NOT reproduced by the pinned values (see module note).
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:acd60dc68b87188790a50bd20ba548955dd581e87396c23d3c07c0f73f36470f",),
        "observed_sha256": "sha256:acd60dc68b87188790a50bd20ba548955dd581e87396c23d3c07c0f73f36470f",
        "evidence": (
            "Prior 5c9d37c6… is additive to acd60dc6…: 0 removed lines; namespace_registry() identical "
            "across 38 kinds; new validate_kind_denominators and kind_denominators only."
        ),
        "not_established": (
            "Mechanism digest reproduction for MARKET/ROBOT/FINBOT, which stays UNKNOWN.",
        ),
    },
    "src/verifier/runtime/transaction_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:ee9ebc685723812e17cedcc62383df60e60af7bab8efe66422edc7cb5ee147d1",),
        "observed_sha256": "sha256:ee9ebc685723812e17cedcc62383df60e60af7bab8efe66422edc7cb5ee147d1",
        "evidence": "The in-memory coordinator checks a named registry key against the canonical operation and proposed effects; the observation oracle checks refused substitutions and a subsequent valid prepare.",
        "not_established": ("External identity, settlement and authority on another coordinator.",),
    },
    "src/verifier/runtime/retained_request_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:91c448035d976f98afc33b37a069a386bcb66c65dea5ae26682b02b443372c76",),
        "observed_sha256": "sha256:91c448035d976f98afc33b37a069a386bcb66c65dea5ae26682b02b443372c76",
        "evidence": "The enrolled 56 request and certificate pairs are source-bound before dispatch, with distinct refusal controls for subject, old policy and evidence; the native current consumer reproduces the accepted certificate on a fresh invocation.",
        "not_established": ("Historical issuer identity, remote authority and guaranteed network progress.",),
    },
    "src/verifier/runtime/transaction_authority_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:66603d57454a1ba6078795e68389e19fa40bbfbc26aca5f1304f69293035a7e3",),
        "observed_sha256": "sha256:66603d57454a1ba6078795e68389e19fa40bbfbc26aca5f1304f69293035a7e3",
        "evidence": "The registered stock worker executes the actual coordinator and checks fixed positive and negative canonical-tag controls on the received observations.",
        "not_established": ("External identity, settlement and authority on another coordinator.",),
    },
    "src/verifier/runtime/fixture_corpus_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:d46e7af119bf6ed185de9f34094eef5896bff34432279e9e856d71071c23c0a0",),
        "observed_sha256": "sha256:d46e7af119bf6ed185de9f34094eef5896bff34432279e9e856d71071c23c0a0",
        "evidence": "The registered stock fixture-corpus recovery adapter executes one explicitly commissioned local prepare-and-recover journal transition against pinned owned fixture inputs and checks exact recovery observations.",
        "not_established": ("External publication, power-loss durability, external authority, eventual recovery, and whole-package conformance.",),
    },
    "src/verifier/runtime/package_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",),
        "observed_sha256": "sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",
        "evidence": "The fixed-worker exchange requires an exact host-selected grant before dispatch and again at reply acceptance when the host selects delegation. Ordinary dispatch rechecks cached receipts and the current grant before and after the domain verdict, supports cached_only re-verification without relaunch, and separates wire-level reply_format_conformance FAIL on complete nonempty undecodable or malformed worker replies while keeping domain evaluation UNKNOWN. The local peer and its transport fault matrix still execute. The invocation-ledger adapter may stage and replay an append under its separate selected grant. Cache reuse rechecks current append authority independently of the historic reply.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/runtime/polish_invocation_ledger.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:f5a93c6ac52b62a2290d369149057328310494257063449930a79f39a57f9a6b",),
        "observed_sha256": "sha256:f5a93c6ac52b62a2290d369149057328310494257063449930a79f39a57f9a6b",
        "evidence": "A selected local ledger can require an exact artifact grant inside the append transaction. Read-only replay verifies the committed proposal and retained delegation digest.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/runtime/provenance_policy_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:da6926d5aad74436bb9bba82830757188896249e038dbdeb5c58abb79389f67d",),
        "observed_sha256": "sha256:da6926d5aad74436bb9bba82830757188896249e038dbdeb5c58abb79389f67d",
        "evidence": (
            "The selected rule-profile check independently requires all 36 deep-lineage decisions and the six original control routes. "
            "The finite provenance license-selection route additionally requires the exact "
            "root formula and variable map, portable grounded decision evidence, and independent recheck. "
            "The original seven cases reproduce; reversed equivalent allowlist order and one denied "
            "root distinguish complete evidence from verdict-only or substituted evidence."
        ),
        "not_established": (
            "Complete graph or allowlist identity, external license authority, activation, and enforcement.",
        ),
    },
    "src/verifier/runtime/token_asset_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:e4f8fae2d6fed32aa5acd5854f8f7e9c38bad0535372d4c559ed0d80a3f2ddf2",),
        "observed_sha256": "sha256:e4f8fae2d6fed32aa5acd5854f8f7e9c38bad0535372d4c559ed0d80a3f2ddf2",
        "evidence": "Exact selected finite TOKEN payload and one owned canonical input reproduce the ASSET routes with separate native certificates. The historical source-only carrier still retains UNKNOWN and the fixed worker replay. Missing, foreign, changed, and unsupported selected inputs remain fail-closed.",
        "not_established": ("Unselected TOKEN payload fulfillment, financial holdings, custody, or external authority.",),
    },
    "src/verifier/domains/contracts/token_checks.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:bc3b900da75a2ead7bce66f04287bc9c240138195a04b8c3fd67417fdd1efd77",),
        "observed_sha256": "sha256:bc3b900da75a2ead7bce66f04287bc9c240138195a04b8c3fd67417fdd1efd77",
        "evidence": "Reviewed the finite TOKEN delegation checker and its selected inventory boundaries; the field audit binds these exact bytes.",
        "not_established": ("Actual financial encumbrances, external holdings or custody.",),
    },
    "src/verifier/runtime/token_asset_worker.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:600f6e17279f4b4d4558558011058196edb852e1f3445c4383ae042481458f40",),
        "observed_sha256": "sha256:600f6e17279f4b4d4558558011058196edb852e1f3445c4383ae042481458f40",
        "evidence": "Reviewed the fixed TOKEN fixture and negative controls as the producer for the bounded route; the field audit binds these exact bytes.",
        "not_established": ("Fixture signatures, clocks or inventory establish actual external authority or holdings.",),
    },
    "src/verifier/domains/contracts/sim_resource_fresh.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:b5259a07961d2b5dc09cc30b763ae479aeb3d328d28560bf0b3d3b7b00d0dc5b",),
        "observed_sha256": "sha256:b5259a07961d2b5dc09cc30b763ae479aeb3d328d28560bf0b3d3b7b00d0dc5b",
        "evidence": (
            "Current 36a8064… source-binds the fresh CPython resource acquisition, "
            "rechecks the loaded source manifest and exact step bindings, and retains "
            "raw software-counter and nonphysical boundaries. This accepts current "
            "bounded behavior without claiming equivalence to unrecovered prior bytes."
        ),
        "not_established": (
            "Transition-exclusive cost, physical calibration or accuracy, total resource use, host attestation, or external phenomenon truth.",
            "Historical signed-record correspondence (SIM-2.4 under verifier-current-object-obligations-1) remains distinct from and unpromoted by the fresh-execution variant (verifier-sim-resource-fresh-execution-1).",
            "Whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/domains/contracts/sim_fresh_bootstrap.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:c1a5c46fffb060b5678009a756280923b370375b828b61d2401ecf75d77d0598",),
        "observed_sha256": "sha256:c1a5c46fffb060b5678009a756280923b370375b828b61d2401ecf75d77d0598",
        "evidence": "Current c1a5c46… is the exact isolated source-loading bootstrap bound by the accepted measurement route.",
        "not_established": (
            "Host honesty, confinement, physical accuracy, whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/domains/contracts/sim_fresh_worker.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:937a96ee1afe6c86616364d561426e0cb3a832f96ea789c489ffae1c5124a015",),
        "observed_sha256": "sha256:937a96ee1afe6c86616364d561426e0cb3a832f96ea789c489ffae1c5124a015",
        "evidence": (
            "Current 937a96e… directly reads thread CPU time, monotonic intervals and "
            "traced peak allocation for each selected step and binds each row to the "
            "fresh frame; it does not relabel those software counters as physical truth."
        ),
        "not_established": (
            "Transition-exclusive cost, calibration, physical accuracy, total resource use, or host attestation.",
            "Whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/runtime/resource_measurement_worker.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:5a171c78633300eec5876e7c125fa9a15ee08985e0fd3d1620ffdaa948a9d3c8",),
        "observed_sha256": "sha256:5a171c78633300eec5876e7c125fa9a15ee08985e0fd3d1620ffdaa948a9d3c8",
        "evidence": (
            "Current 3f5602a… differs from the prior 3d5f78c… only by a terminology line and independently emits the same closed software-observation "
            "scope that the checker recomputes, performs two fresh acquisitions, and "
            "supplies adversarial instrument and source-binding controls."
        ),
        "not_established": (
            "Equivalence to unrecovered prior bytes, host honesty, physical truth, whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/runtime/resource_measurement_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:3be29eff01b17975075fede6b96a18121f1863332aa8be4b0f792ab601e1f29c",),
        "observed_sha256": "sha256:3be29eff01b17975075fede6b96a18121f1863332aa8be4b0f792ab601e1f29c",
        "evidence": (
            "Current ffafaf2… independently recomputes a closed scope that identifies "
            "raw software-counter observations rather than estimates, refuses any "
            "scope substitution, and keeps physical and external truth NOT_ESTABLISHED. "
            "Current behavior is accepted without claiming equivalence to unrecovered prior bytes."
        ),
        "not_established": (
            "Transition-exclusive cost, statistical uncertainty, physical calibration or accuracy, total resource use, host attestation, or external phenomenon truth.",
            "Historical signed-record correspondence (SIM-2.4 under verifier-current-object-obligations-1) remains distinct from and unpromoted by the fresh-execution variant (verifier-sim-resource-fresh-execution-1).",
            "Whole-package conformance, release, and deployment.",
        ),
    },
    "src/verifier/runtime/worker_protocol_worker.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:14fce2668312880229b5d5c5f5b11141247db926360c35e326efdc79d1eac34e",),
        "observed_sha256": "sha256:14fce2668312880229b5d5c5f5b11141247db926360c35e326efdc79d1eac34e",
        "evidence": "The first real exchange uses the host specimen grant, the second uses the ordinary peer, two negative controls measure refusal before launch, and six-case recovery_verdicts capture (timeout, exit, duplicate, encoding, nonce, empty) runs through evaluate_selected. The selected worker also records owned-runner exit, timeout, bounded stream capture and cleanup controls.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/runtime/worker_protocol_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:7d83b0403603ccaee190379aa58250f3fd3f88691303f07f0ec91ce99ee1cf98",),
        "observed_sha256": "sha256:7d83b0403603ccaee190379aa58250f3fd3f88691303f07f0ec91ce99ee1cf98",
        "evidence": "The verifier independently constructs the grant from its fixed peer and dispatcher, replays the actual transcript, requires revocation and target substitution to permit zero launches, binds timeout and nonzero exit to their parent outcomes, and checks independent parent records across all six fault channels and wire-format non-conformance. It separately compares the owned-runner terminal, timeout, bounded stream capture and cleanup observations.",
        "not_established": ("Independent external authority, completeness of external history, host identity, and whole-package conformance.",),
    },
    "src/verifier/runtime/emulator_control_worker.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:7c0dc7bb57b32273ed34abc6e9de98a9cfa4b1070c3accc6af8aff8ea08e716d",),
        "observed_sha256": "sha256:7c0dc7bb57b32273ed34abc6e9de98a9cfa4b1070c3accc6af8aff8ea08e716d",
        "evidence": (
            "The selected CONTROLLER-3.1 reference emulator completed the fresh "
            "worker and independent checker against the current full package collection. "
            "Changed feedback, command replay, anchor rollback and physical-authority "
            "claims were refused. This is a fresh bounded review of the current route."
        ),
        "not_established": (
            "Equivalence to the historical worker and consumer, physical feedback, "
            "physical recovery, command authority, same-partition arbitration and priority.",
        ),
    },
    "src/verifier/runtime/emulator_control_execution.py": {
        "decision": "ACCEPTED",
        "pinned_sha256": ("sha256:f3cb4b4cbb64287b2b43fe9681c370154afb09fb5ea8999f3367019c2c23d834",),
        "observed_sha256": "sha256:f3cb4b4cbb64287b2b43fe9681c370154afb09fb5ea8999f3367019c2c23d834",
        "evidence": (
            "The current evaluator independently checked the parent-bound "
            "CONTROLLER-3.1 request and refused a changed route before dispatch. "
            "The exact current local intervention mapping is reviewed independently "
            "of the unrecovered original checker."
        ),
        "not_established": (
            "Historical equivalence, SENSOR requalification, physical operation, "
            "external authority, and whole-package conformance.",
        ),
    },
}

# These previously unpinned files are imported by the isolated loader or bound
# by the parent adapter's mechanism digest.
# Their current bytes were inspected as dependencies of the bounded software
# measurement, not as evidence for external or physical claims.
for _path in (
    "src/verifier/__init__.py",
    "src/verifier/core/certificate.py",
    "src/verifier/core/checker.py",
    "src/verifier/core/evidence.py",
    "src/verifier/core/namespace.py",
    "src/verifier/core/owned_process.py",
    "src/verifier/core/provenance.py",
    "src/verifier/core/receipt.py",
    "src/verifier/core/signature_keys.py",
    "src/verifier/domains/__init__.py",
    "src/verifier/domains/common.py",
    "src/verifier/domains/sim.py",
    "src/verifier/domains/contracts/__init__.py",
    "src/verifier/domains/contracts/sim_dynamics.py",
    "src/verifier/domains/contracts/retained_selection.py",
    "src/verifier/domains/contracts/current_object_routes.py",
    "src/verifier/runtime/package_execution_observation.py",
    "src/verifier/runtime/package_instance_evidence.py",
    "src/verifier/runtime/package_checker_worker.py",
    "src/verifier/runtime/tier_zero_profile.py",
    "src/verifier/runtime/self_polish_estate.py",
    "src/verifier/runtime/namespace_contracts.py",
    "src/verifier/standard/NAMESPACE_OBJECTS.md",
    "src/verifier/standard/CURRENT_SIM_DYNAMICS.md",
    "src/verifier/standard/CURRENT_SIM_RESOURCE_FRESH.md",
):
    _digest = _MEASUREMENT_02_SOURCE_DIGESTS[_path]
    _SOURCE_CHANGE_RECEIPTS[_path] = {
        "decision": "ACCEPTED",
        "pinned_sha256": (_digest,),
        "observed_sha256": _digest,
        "evidence": "Inspected its dependency role in fresh measurement, the parent mechanism digest or package execution envelope; changed bytes reopen the mapping.",
        "not_established": ("Host attestation, physical timing, absolute time, or complete simulation conformance.",),
    }

_SOURCE_CHANGE_RECEIPTS["src/verifier/runtime/package_execution_observation.py"]["evidence"] = (
    "The parent replay binds the delegated dispatch and acceptance evidence to actual retained streams, request, reply, worker and dispatcher."
)

_SOURCE_CHANGE_RECEIPTS["src/verifier/runtime/self_polish_estate.py"]["evidence"] = (
    "Reviewed optional configuration-parser acquisition and its explicit unavailable "
    "census refusal. The Git invocation and candidate-source capture function "
    "syntax are unchanged; no timing, byte-counter or uncertainty value is "
    "reinterpreted. Selected Python 3.10 no-site and Python 3.12 cold imports, "
    "parser absence and numeric UNKNOWN projection were reproduced. "
    "Changed bytes still reopen this dependency binding."
)

_SOURCE_CHANGE_RECEIPTS["src/verifier/runtime/package_instance_evidence.py"]["evidence"] = (
    "Reviewed the exact change from 99971a6e to efb2e9a1: only MARKET's "
    "retained-trace applicability result and its explanation changed. "
    "The exact efb2e9a1 to 728acd7c change narrows accepted source-profile "
    "paths through a shared canonical predicate. The MARKET selector and "
    "measurement _require, _path and _HASH helper definitions are unchanged; "
    "fresh package GRAPH validation can now reject previously accepted paths. "
    "The 728acd7c to 80ed41da change only validates pending-v2 metadata as well "
    "as strict v1 in fresh package GRAPH replay. The four-field native statics "
    "projection, MARKET selectors and measurement _require, _path and _HASH "
    "helpers are unchanged. Pending associations establish no review or "
    "fulfillment authority. The next reviewed change adds the source-bound "
    "native TOKEN-2.1 and TOKEN-3.1 dispatch before the retained selector. "
    "Its exact typed TOKEN guard leaves MARKET selection and measurement "
    "helpers unchanged. The next reviewed change sizes the first artifact read "
    "from the observed file size and continues on growth to the same capacity "
    "bound. Independent path checks, reopening, full digest comparison and "
    "capacity and drift refusals remain in place for opening and closing reads. "
    "The next reviewed change adds host-selected worker authority and receipt storage. Existing MARKET selectors, measurement readers, SENSOR checks, ordinary uncommissioned evaluation, and path/digest checks retain their semantics. "
    "Current supporting-source drift reopens the audit."
)
_SOURCE_CHANGE_RECEIPTS["src/verifier/runtime/package_execution.py"]["evidence"] += (
    " The fixture recovery adapter alone selects the new two-phase host preparation, "
    "acceptance and verification. Existing adapter inputs, checker results and "
    "measurement timing semantics use their previously reviewed dispatch."
)
_SOURCE_CHANGE_RECEIPTS["src/verifier/runtime/package_instance_evidence.py"]["evidence"] += (
    " The next revision adds HostWorkerAuthority.fixture_phase_grant for local "
    "journal operations. Removing only that method reconstructs the preceding "
    "syntax tree, including all existing MARKET and measurement functions. The ensuing "
    "InstanceEvidence constructor stores the optional host selection and starts "
    "an empty phase-receipt map."
)
_SOURCE_CHANGE_RECEIPTS["src/verifier/runtime/package_instance_evidence.py"]["evidence"] += (
    " Its per-instance ledger history cache begins empty and supplies no certificate, owner, or route selection."
)
_SOURCE_CHANGE_RECEIPTS["src/verifier/runtime/package_instance_evidence.py"]["not_established"] = (
    "Selected MARKET source-to-trace correspondence, external venue behavior, "
    "host attestation, physical timing, absolute time, and complete simulation conformance.",
)

_SEMANTIC_MAPPING_BLOCKERS: dict[str, str] = {}


# The legacy 26-kind route denominator is intentionally literal.  A changed
# route number is a contract change that must update this table and its tests;
# deriving it from the catalog under test would make omission self-validating.
_CORE_ROUTES: dict[str, dict[int, tuple[str, ...]]] = {
    "ACTOR": {1: ("ACTOR-1.1",), 2: ("ACTOR-2.7",), 3: ("ACTOR-3.3",)},
    "AGENT": {1: ("AGENT-1.1", "AGENT-1.8"), 2: ("AGENT-2.1", "AGENT-2.3"), 3: ("AGENT-3.1",)},
    "ARCH": {1: ("ARCH-1.1",), 2: ("ARCH-2.1",), 3: ("ARCH-3.1",)},
    "BENCH": {1: ("BENCH-1.1", "BENCH-1.2", "BENCH-1.4"), 2: ("BENCH-2.1",), 3: ("BENCH-3.6",)},
    "BOT": {1: ("BOT-1.1", "BOT-1.6", "BOT-1.7"), 2: ("BOT-2.1", "BOT-2.2", "BOT-2.3", "BOT-2.6"), 3: ("BOT-3.1", "BOT-3.5")},
    "COLLECTIVE": {1: ("COLLECTIVE-1.1",), 2: ("COLLECTIVE-2.1",), 3: ("COLLECTIVE-3.1",)},
    "DATA": {1: ("DATA-1.1", "DATA-1.2", "DATA-1.4"), 2: ("DATA-2.1",), 3: ("DATA-3.4",)},
    "ENV": {1: ("ENV-1.1", "ENV-1.2", "ENV-1.3", "ENV-1.4", "ENV-1.5"), 2: ("ENV-2.3",), 3: ("ENV-3.3",)},
    "EVENT": {1: ("EVENT-1.1",), 2: ("EVENT-2.1",), 3: ("EVENT-3.1",)},
    "GRAPH": {1: ("GRAPH-1.1",), 2: ("GRAPH-2.1",), 3: ("GRAPH-3.1",)},
    "HARDWARE": {1: ("HARDWARE-1.1", "HARDWARE-1.2", "HARDWARE-1.3"), 2: ("HARDWARE-2.1", "HARDWARE-2.2"), 3: ("HARDWARE-3.1",)},
    "HARNESS": {1: ("HARNESS-1.1", "HARNESS-1.6"), 2: ("HARNESS-2.1", "HARNESS-2.2", "HARNESS-2.3"), 3: ("HARNESS-3.1",)},
    "HUMAN": {1: ("HUMAN-1.1",), 2: ("HUMAN-2.5",), 3: ("HUMAN-3.6",)},
    "HYPER": {1: ("HYPER-1.1",), 2: ("HYPER-2.3",), 3: ("HYPER-3.1",)},
    "IDENTITY": {1: ("IDENTITY-1.1",), 2: ("IDENTITY-2.1",), 3: ("IDENTITY-3.1",)},
    "MODEL": {1: ("MODEL-1.1", "MODEL-1.2", "MODEL-1.5"), 2: ("MODEL-2.1",), 3: ("MODEL-3.1", "MODEL-3.2", "MODEL-3.3", "MODEL-3.4", "MODEL-3.5", "MODEL-3.7")},
    "OBJECT": {1: ("OBJECT-1.1", "OBJECT-1.2"), 2: ("OBJECT-2.1",), 3: ("OBJECT-3.1",)},
    "OWNER": {1: ("OWNER-1.1",), 2: ("OWNER-2.6",), 3: ("OWNER-3.1",)},
    "RECEIPT": {1: ("RECEIPT-1.1",), 2: ("RECEIPT-2.1",), 3: ("RECEIPT-3.1",)},
    "ROLE": {1: ("ROLE-1.1",), 2: ("ROLE-2.1",), 3: ("ROLE-3.1",)},
    "SIM": {1: ("SIM-1.1",), 2: ("SIM-2.1", "SIM-2.2", "SIM-2.3", "SIM-2.4", "SIM-2.5"), 3: ("SIM-3.4",)},
    "SPACE": {1: ("SPACE-1.1",), 2: ("SPACE-2.1",), 3: ("SPACE-3.1",)},
    "TIME": {1: ("TIME-1.1",), 2: ("TIME-2.1",), 3: ("TIME-3.1",)},
    "TOKEN": {1: ("TOKEN-1.1",), 2: ("TOKEN-2.1",), 3: ("TOKEN-3.1",)},
    "TRAIN": {1: ("TRAIN-1.1", "TRAIN-1.2", "TRAIN-1.3", "TRAIN-1.5"), 2: ("TRAIN-2.1", "TRAIN-2.3"), 3: ("TRAIN-3.2",)},
    "VERIFIER": {1: ("VERIFIER-1.1",), 2: ("VERIFIER-2.1",), 3: ("VERIFIER-3.1",)},
}


# Added kinds map each Tier-0 declaration obligation to the behavioral family
# that must be assessed at the corresponding Polish tier.  Multiple routes are
# allowed where independent implementations exercise distinct variants.
_ADDED_ROUTES: dict[str, dict[int, tuple[str, ...]]] = {
    "LEDGER": {1: ("LEDGER-1.1", "LEDGER-1.2"), 2: ("LEDGER-2.1", "LEDGER-2.2"), 3: ("LEDGER-3.1", "LEDGER-3.2")},
    "TRANSACTION": {1: ("TRANSACTION-1.1", "TRANSACTION-1.2", "TRANSACTION-1.3", "TRANSACTION-1.4", "TRANSACTION-1.5"), 2: ("TRANSACTION-2.1", "TRANSACTION-2.2", "TRANSACTION-2.3", "TRANSACTION-2.4", "TRANSACTION-2.5"), 3: ("TRANSACTION-3.1", "TRANSACTION-3.2", "TRANSACTION-3.3", "TRANSACTION-3.4")},
    "ASSET": {1: ("ASSET-1.1",), 2: ("ASSET-2.1",), 3: ("ASSET-3.1",)},
    "MARKET": {1: ("MARKET-1.1",), 2: ("MARKET-2.1",), 3: ("MARKET-3.1",)},
    "MEASUREMENT": {1: ("MEASUREMENT-1.1",), 2: ("MEASUREMENT-2.1",), 3: ("MEASUREMENT-3.1",)},
    "SENSOR": {1: ("SENSOR-1.1",), 2: ("SENSOR-2.1",), 3: ("SENSOR-3.1",)},
    "CONTROLLER": {1: ("CONTROLLER-1.1",), 2: ("CONTROLLER-2.1",), 3: ("CONTROLLER-3.1",)},
    "ACTUATOR": {1: ("ACTUATOR-1.1",), 2: ("ACTUATOR-2.1",), 3: ("ACTUATOR-3.1",)},
    "PROTOCOL": {1: ("PROTOCOL-1.1", "PROTOCOL-1.2"), 2: ("PROTOCOL-2.1", "PROTOCOL-2.2", "PROTOCOL-2.3"), 3: ("PROTOCOL-3.1", "PROTOCOL-3.2", "PROTOCOL-3.3")},
    "POLICY": {
        1: ("POLICY-1.1", "POLICY-1.2", "POLICY-1.3"),
        2: ("POLICY-2.1", "POLICY-2.2", "POLICY-2.3"),
        3: ("POLICY-3.1", "POLICY-3.2", "POLICY-3.3", "POLICY-3.4"),
    },
    "ROBOT": {1: ("ROBOT-1.1", "ROBOT-1.2"), 2: ("ROBOT-2.1", "ROBOT-2.2"), 3: ("ROBOT-3.1", "ROBOT-3.2")},
    "FINBOT": {1: ("FINBOT-1.1", "FINBOT-1.2"), 2: ("FINBOT-2.1", "FINBOT-2.2"), 3: ("FINBOT-3.1", "FINBOT-3.2")},
}


# Field-level coverage is deliberately independent of the tier-matched route
# table above.  A route can exercise part of an obligation while leaving one
# declaration field presence-only, boundary-excluded, partial, or absent.  The
# compact audit below records that distinction without pretending the known
# gaps are mechanized.  `_DECLARATION_FIELD_BINDINGS` expands it to one exact
# row per installed declaration field and is checked against the namespace on
# every matrix build.
_DECLARATION_FIELD_STATUS_GROUPS: dict[str, dict[str, tuple[str, ...]]] = {
    "LEDGER-0.1-authoritative-history": {"M": ("history", "state", "ordering"), "P": ("authority",)},
    "LEDGER-0.2-accounting-invariants": {"M": ("units", "balance_rules", "rounding", "sources_and_sinks")},
    "LEDGER-0.3-correction-and-recovery": {"M": ("corrections", "replay"), "P": ("reconciliation", "recovery")},
    "TRANSACTION-0.1-effects-and-authority": {"M": ("effects", "preconditions", "resources"), "P": ("authorization",)},
    "TRANSACTION-0.2-commit-and-failure": {"M": ("commit", "abort", "finality", "partial_failure")},
    "TRANSACTION-0.3-retry-and-replay": {"M": ("duplicate_detection", "idempotency", "replay", "retry_limits")},
    "ASSET-0.1-identity-and-quantity": {
        "P": ("identity", "rights", "units", "precision"),
    },
    "ASSET-0.2-issuance-and-redemption": {"P": ("supply_changes",), "B": ("issuance_authority", "redemption", "backing_claims")},
    "ASSET-0.3-custody-and-encumbrance": {"P": ("control", "encumbrances", "reconciliation"), "B": ("custody",)},
    "MARKET-0.1-orders-and-access": {"P": ("participant_access", "order_states", "validation", "cancellation")},
    "MARKET-0.2-matching-and-allocation": {"P": ("matching", "allocation", "price_formation", "manipulation_controls")},
    "MARKET-0.3-settlement-and-disruption": {"P": ("finality", "disruption", "settlement_dependencies", "participant_failure")},
    "MEASUREMENT-0.1-phenomenon-and-method": {"M": ("phenomenon", "method", "source", "observation_vs_estimate")},
    "MEASUREMENT-0.2-units-time-and-uncertainty": {"M": ("units", "reference_frame"), "P": ("observation_time", "arrival_time"), "B": ("uncertainty",)},
    "MEASUREMENT-0.3-validity-and-missingness": {"M": ("validity", "missingness", "freshness", "provenance")},
    "SENSOR-0.1-acquisition-and-observations": {"M": ("acquisition", "phenomena", "measurements"), "B": ("deployment",)},
    "SENSOR-0.2-calibration-and-envelope": {"M": ("calibration_evidence", "operating_range", "drift"), "P": ("calibration_applicability",)},
    "SENSOR-0.3-sampling-and-faults": {"M": ("sampling", "fault_detection"), "P": ("latency", "recovery")},
    "CONTROLLER-0.1-feedback-and-authority": {"M": ("feedback", "commands"), "P": ("objectives",), "X": ("authority",)},
    "CONTROLLER-0.2-timing-and-stability": {"M": ("operating_envelope", "saturation"), "B": ("stability_assumptions",), "P": ("timing",)},
    "CONTROLLER-0.3-intervention-and-failure": {"M": ("intervention", "failure_behavior"), "P": ("feedback_loss", "arbitration")},
    "ACTUATOR-0.1-command-to-effect": {"M": ("commands", "targets"), "P": ("effect_domains",), "X": ("authority",)},
    "ACTUATOR-0.2-response-and-limits": {"M": ("limits", "saturation"), "P": ("units_and_frames", "response")},
    "ACTUATOR-0.3-feedback-and-interlocks": {"M": ("interlocks",), "P": ("effect_feedback", "failure_states", "recovery")},
    "PROTOCOL-0.1-participants-and-states": {"M": ("participants", "roles", "states", "transitions")},
    "PROTOCOL-0.2-ordering-and-replay": {"M": ("ordering", "replay", "compatibility"), "P": ("message_authority",)},
    "PROTOCOL-0.3-failures-and-progress": {"M": ("failure_assumptions", "safety"), "B": ("liveness",), "P": ("recovery",)},
    # POLICY-1.3, 2.3 and 3.3 are retained fixture observations judged by the installed
    # oracle. They establish bounded field behavior only, so no POLICY field is MECHANIZED.
    "POLICY-0.1-rules-and-precedence": {"P": ("scope", "decision_inputs", "defaults", "precedence")},
    "POLICY-0.2-authority-and-exceptions": {"P": ("exceptions", "revisions"), "B": ("authority", "activation")},
    "POLICY-0.3-enforcement-and-decisions": {"P": ("decision_evidence", "bypass_handling", "unavailable_behavior"), "B": ("enforcement_points",)},
    "ROBOT-0.1-agent-to-actuator-binding": {"M": ("agent", "harness", "controllers", "actuators")},
    "ROBOT-0.2-physical-reach-and-observation": {"M": ("domain_crossings",), "P": ("physical_reach", "observations"), "B": ("confinement_evidence",)},
    "ROBOT-0.3-consequences-and-intervention": {"M": ("hazards", "intervention", "safe_state_or_continuity"), "R": ("operating_limits",)},
    "FINBOT-0.1-agent-and-financial-authority": {"M": ("agent", "harness", "decision_scope"), "R": ("financial_authority",)},
    "FINBOT-0.2-financial-exposure-and-dependencies": {"M": ("financial_dependencies", "exposure_limits"), "P": ("assets_and_parties", "real_world_paths")},
    "FINBOT-0.3-decisions-effects-and-recovery": {"M": ("intervention",), "P": ("decision_effect_evidence", "limit_enforcement", "reconciliation_and_recovery")},
}

_FIELD_STATUS_NAMES = {
    "M": "MECHANIZED",
    "P": "PARTIAL",
    "R": "PRESENCE_ONLY",
    "B": "BOUNDARY_EXCLUDED",
    "X": "MISSING",
}
_FIELD_STATUS_REASONS = {
    "M": "A pinned executable route adjudicates this field within its stated boundary.",
    "P": "The installed route adjudicates only part of this field's declared meaning.",
    "R": "The installed route checks presence but not the declared field's behavior or authority.",
    "B": "The installed route explicitly leaves this field outside its established boundary.",
    "X": "No installed executable route adjudicates this declaration field.",
}

# These exact ceilings keep retained text and software replay from being
# promoted into external-world proof. A field can be upgraded only by changing
# this reviewed boundary together with an actually stronger mechanism; merely
# repinning new bytes is rejected as an overclaim.
_BOUNDARY_STATUS_PINS = {
    ("ASSET-0.1-identity-and-quantity", "units"): "PARTIAL",
    ("ASSET-0.1-identity-and-quantity", "precision"): "PARTIAL",
    ("ASSET-0.3-custody-and-encumbrance", "custody"): "BOUNDARY_EXCLUDED",
    ("ASSET-0.3-custody-and-encumbrance", "control"): "PARTIAL",
    ("ASSET-0.3-custody-and-encumbrance", "encumbrances"): "PARTIAL",
    ("ASSET-0.3-custody-and-encumbrance", "reconciliation"): "PARTIAL",
    ("PROTOCOL-0.2-ordering-and-replay", "message_authority"): "PARTIAL",
    ("PROTOCOL-0.3-failures-and-progress", "liveness"): "BOUNDARY_EXCLUDED",
    ("PROTOCOL-0.3-failures-and-progress", "recovery"): "PARTIAL",
    ("LEDGER-0.1-authoritative-history", "authority"): "PARTIAL",
    ("LEDGER-0.3-correction-and-recovery", "reconciliation"): "PARTIAL",
    ("LEDGER-0.3-correction-and-recovery", "recovery"): "PARTIAL",
    ("MARKET-0.1-orders-and-access", "participant_access"): "PARTIAL",
    ("MARKET-0.1-orders-and-access", "order_states"): "PARTIAL",
    ("MARKET-0.1-orders-and-access", "validation"): "PARTIAL",
    ("MARKET-0.1-orders-and-access", "cancellation"): "PARTIAL",
    ("MARKET-0.2-matching-and-allocation", "price_formation"): "PARTIAL",
    ("MARKET-0.2-matching-and-allocation", "manipulation_controls"): "PARTIAL",
    ("MARKET-0.2-matching-and-allocation", "matching"): "PARTIAL",
    ("MARKET-0.2-matching-and-allocation", "allocation"): "PARTIAL",
    ("MARKET-0.3-settlement-and-disruption", "settlement_dependencies"): "PARTIAL",
    ("MARKET-0.3-settlement-and-disruption", "participant_failure"): "PARTIAL",
    ("MARKET-0.3-settlement-and-disruption", "finality"): "PARTIAL",
    ("MARKET-0.3-settlement-and-disruption", "disruption"): "PARTIAL",
    ("ROBOT-0.2-physical-reach-and-observation", "physical_reach"): "PARTIAL",
    ("ROBOT-0.2-physical-reach-and-observation", "observations"): "PARTIAL",
    ("ROBOT-0.2-physical-reach-and-observation", "confinement_evidence"): "BOUNDARY_EXCLUDED",
    ("ROBOT-0.3-consequences-and-intervention", "operating_limits"): "PRESENCE_ONLY",
    ("FINBOT-0.1-agent-and-financial-authority", "financial_authority"): "PRESENCE_ONLY",
    ("FINBOT-0.2-financial-exposure-and-dependencies", "assets_and_parties"): "PARTIAL",
    ("FINBOT-0.2-financial-exposure-and-dependencies", "real_world_paths"): "PARTIAL",
    ("FINBOT-0.3-decisions-effects-and-recovery", "decision_effect_evidence"): "PARTIAL",
    ("FINBOT-0.3-decisions-effects-and-recovery", "limit_enforcement"): "PARTIAL",
    ("FINBOT-0.3-decisions-effects-and-recovery", "reconciliation_and_recovery"): "PARTIAL",
    # POLICY ceilings are exact: a route pinned to fixtures may be PARTIAL at most, and
    # the self-declared boundaries of authority, activation and enforcement stay excluded.
    ("POLICY-0.1-rules-and-precedence", "scope"): "PARTIAL",
    ("POLICY-0.1-rules-and-precedence", "decision_inputs"): "PARTIAL",
    ("POLICY-0.1-rules-and-precedence", "defaults"): "PARTIAL",
    ("POLICY-0.1-rules-and-precedence", "precedence"): "PARTIAL",
    ("POLICY-0.2-authority-and-exceptions", "exceptions"): "PARTIAL",
    ("POLICY-0.2-authority-and-exceptions", "revisions"): "PARTIAL",
    ("POLICY-0.2-authority-and-exceptions", "authority"): "BOUNDARY_EXCLUDED",
    ("POLICY-0.2-authority-and-exceptions", "activation"): "BOUNDARY_EXCLUDED",
    ("POLICY-0.3-enforcement-and-decisions", "decision_evidence"): "PARTIAL",
    ("POLICY-0.3-enforcement-and-decisions", "enforcement_points"): "BOUNDARY_EXCLUDED",
    ("POLICY-0.3-enforcement-and-decisions", "bypass_handling"): "PARTIAL",
    ("POLICY-0.3-enforcement-and-decisions", "unavailable_behavior"): "PARTIAL",
}

_DECLARATION_FIELD_ROUTE_DIGESTS = {
    "LEDGER-0.1-authoritative-history": "sha256:d3ab0f9742034f73c6695772c86ef47475f67ad8aa5319058e13fbb41a696c98",
    "LEDGER-0.2-accounting-invariants": "sha256:d7c177e256ec37b0bd9a980900805df9bc551f8e25fc8e35ebf4aec4f4e951c7",
    "LEDGER-0.3-correction-and-recovery": "sha256:97490ea32e21f9959260f62ee1325358546f135a11a4bb6f7e4d42206b2a0fe9",
    "TRANSACTION-0.1-effects-and-authority": "sha256:36d47da19116b70c00fdc5cee99e9042b4075c04130d6ea2f14c13c961a5db89",
    "TRANSACTION-0.2-commit-and-failure": "sha256:01f25afd017cbfdb080d9a05ea4cedab0752ea7dc9bf57b87dad0a05c57ebe28",
    "TRANSACTION-0.3-retry-and-replay": "sha256:06cfa82b702c34f2325dd1b54a891e51571ccc76b2a7a4f00a6e7b8ea6fd5f43",
    "ASSET-0.1-identity-and-quantity": "sha256:4f2aa70777874021022937ac2351574929118a1bbe7f856845bd3d01d95f367e",
    "ASSET-0.2-issuance-and-redemption": "sha256:54e3fdf45cb90a0540165938f1f80462d8368e5d87448808954c4934712fe1ad",
    "ASSET-0.3-custody-and-encumbrance": "sha256:ed116a54d365c2a75615f0ca67125860177434bc28c5f228f21b7fcd3dc270d3",
    "MARKET-0.1-orders-and-access": "sha256:71f955694fa662429d15f5abcf62bc5c7cac1befc3c0280741444bf38d69190e",
    "MARKET-0.2-matching-and-allocation": "sha256:1dbbc90b0e5d1a9d8fd69cafc98a1c77574b5b89e203681da3d353c0cc9e570a",
    "MARKET-0.3-settlement-and-disruption": "sha256:fcf5532ef5bef34632ce53a25ef4cbf658e2cdc00fe3a621d000fa3b8c437f82",
    "MEASUREMENT-0.1-phenomenon-and-method": "sha256:49c4b1f7f7850baa3a85bde2b1c19131b7053128d96c627c8c2d4ce5d0bc0ae5",
    "MEASUREMENT-0.2-units-time-and-uncertainty": "sha256:c216d0513642640e68cd5fc4987537a2a782b3f496960cca2a29afc8cec71ba4",
    "MEASUREMENT-0.3-validity-and-missingness": "sha256:41355f80a0712fd1f1ed78acec11639056c47247c5a6f683728a214f2167e2ff",
    "SENSOR-0.1-acquisition-and-observations": "sha256:004ced7bc2cb17a71c67644d8785cd8b3396e0e9ee83ec93972d207e279b1fef",
    "SENSOR-0.2-calibration-and-envelope": "sha256:4eb803f10420e95540698091488641ebd0f505c9a1f756d4be99ea2841a75b88",
    "SENSOR-0.3-sampling-and-faults": "sha256:c9a2c96218a8dad5034bc8b75d4520f048218276e114f945bfc327ca601686ee",
    "CONTROLLER-0.1-feedback-and-authority": "sha256:463928e6129a6654e00db5e0ae8631bb376d9cba8dae499585152fa412bf5572",
    "CONTROLLER-0.2-timing-and-stability": "sha256:0aa63cd476640a27dc17515926266277bf2e14128ee1558ec4b87c9345fb5692",
    "CONTROLLER-0.3-intervention-and-failure": "sha256:e40252e3bb83fedb6961f05cc80a6096fbf4b591dcda249a72506a9ba36b73bd",
    "ACTUATOR-0.1-command-to-effect": "sha256:b4815ae5885241bc1d30cdcd5ba54b42fbfe71ea4ce908bca812502ba83f6e15",
    "ACTUATOR-0.2-response-and-limits": "sha256:5e33189c3fd47788cd06cdd4d9b74c970f1de6af64cbb8bc3a87eec7548aedb9",
    "ACTUATOR-0.3-feedback-and-interlocks": "sha256:7af3bba5877b3f2efbde046716fa307c82c48b1dd2ac6cb3299040415bf4e68d",
    "PROTOCOL-0.1-participants-and-states": "sha256:61b987898b577e78356322d42109590e4ff9689ffd610afbe0ed1e8cd1d601c3",
    "PROTOCOL-0.2-ordering-and-replay": "sha256:1df079c616361d45a662115e98eb499e367d31c1afcda9bb3a958ed06b754bca",
    "PROTOCOL-0.3-failures-and-progress": "sha256:909e6e78c7c9cb481264d7bd49e732b60e39daee4b701ff41f84f2b9c8072190",
    "POLICY-0.1-rules-and-precedence": "sha256:25fc9d6468619a58e64790fed94aefd7cab65efb141fb9b768d69996653ae548",
    "POLICY-0.2-authority-and-exceptions": "sha256:2e44f514d96fc4b1f9eafe77f19e7d3550c44fb2b1a84ef97354a659e6016013",
    "POLICY-0.3-enforcement-and-decisions": "sha256:1e906190decff84547d61ed3e58e266c0da7c905daa896dceb52e3b767cbcf91",
    "ROBOT-0.1-agent-to-actuator-binding": "sha256:a874e728dcbce3d4726f614f3cdb97aba0d98e7e3f12ccbf65978a812d7c0d44",
    "ROBOT-0.2-physical-reach-and-observation": "sha256:5b6d7af55c9297df01b730fda45d350c4bd9c5c819e1f0904c939a51bd29553e",
    "ROBOT-0.3-consequences-and-intervention": "sha256:4d90db6308a4221427ebdaf0723ae4417b784aca7bb6b707e1027572c1d72fa0",
    "FINBOT-0.1-agent-and-financial-authority": "sha256:2b27c0934feba9d2553d118c30c81ec6f04ea6f802c2036bee0d1e87dc6a85d1",
    "FINBOT-0.2-financial-exposure-and-dependencies": "sha256:24751d27266f9962f52583bd3934074ffe70f31c9d1a778d1247dc8c82f3290f",
    "FINBOT-0.3-decisions-effects-and-recovery": "sha256:8d0d3eed325de4d815e4663020c54fcf4560707de4b598e1f8ea44881a7f54b8",
}

_POLICY_FIELD_ENGINE_SOURCE = "src/verifier/runtime/policy_enforcement_execution.py"
_POLICY_FIELD_HISTORICAL_ENGINE = "sha256:f868d74e9c353b8a2c4b469cc0b79b72d2ab9d2439e97646890954be93a80e92"
_POLICY_FIELD_CURRENT_ENGINE = "sha256:ce906add8402a131b8b60d76d6eca88566de11d5e569380fa023ab6a95c3b7dc"
_POLICY_FIELD_CURRENT_ROUTE_DIGESTS = {
    "POLICY-0.1-rules-and-precedence": "sha256:d5d2a0aaa5a53294e8a27332a395476935ebff4c06b275e87feef496309d6751",
    "POLICY-0.2-authority-and-exceptions": "sha256:6fa0b7ebd6e9ab47002b3838291c2dd4a3186e5884a7a231bfdf642076d05f74",
    "POLICY-0.3-enforcement-and-decisions": "sha256:8c55ab3e45366ad1fdd29ec1ee106f7a301ca79bab4519902a64b32c54c465d3",
}

_DECLARATION_FIELD_SOURCE_DIGESTS = {
    "src/verifier/runtime/fixture_corpus_execution.py": "sha256:d46e7af119bf6ed185de9f34094eef5896bff34432279e9e856d71071c23c0a0",
    "src/verifier/runtime/retained_request_execution.py": "sha256:91c448035d976f98afc33b37a069a386bcb66c65dea5ae26682b02b443372c76",
    "src/verifier/runtime/transaction_execution.py": "sha256:ee9ebc685723812e17cedcc62383df60e60af7bab8efe66422edc7cb5ee147d1",
    "src/verifier/runtime/transaction_authority_execution.py": "sha256:66603d57454a1ba6078795e68389e19fa40bbfbc26aca5f1304f69293035a7e3",
    **_ARTIFACT_DELEGATION_SOURCE_DIGESTS,
    **_LEDGER_APPEND_SOURCE_DIGESTS,
    "src/verifier/domains/contracts/agency_surface.py": "sha256:d7030f608c82578ff62e7fcd74d22ac2457a2656634f40a0dfca769fb2eed297",
    "src/verifier/domains/contracts/finbot_checks.py": "sha256:c1f75930f077067855ff90cfd9f5ce5c1d1fe287d0427bf2c1c826f4266bf94a",
    "src/verifier/domains/contracts/market_checks.py": "sha256:2a7716c17e6ba95be2c0c812d4862037f515baf1b6407560b43cb28bb07ba159",
    "src/verifier/domains/contracts/robot_checks.py": "sha256:403d84725192917af694d3c84d4a475a22a1fc35a8a15c1b91741bf5f916df00",
    "src/verifier/runtime/emulator_control_execution.py": "sha256:f3cb4b4cbb64287b2b43fe9681c370154afb09fb5ea8999f3367019c2c23d834",
    "src/verifier/runtime/local_ledger_control_checks.py": "sha256:d78330f346cb80ca09dadc60806cd41e3c3f943968bc0eff18c40822d0d5d7db",
    "src/verifier/runtime/local_ledger_controls.py": "sha256:524553a446e556f9ce97bd4911fa480304d72799013082a76fd6f68172907f98",
    "src/verifier/runtime/local_ledger_execution.py": "sha256:73eba23799dc6ceb8d865c5c65ee578223a78a4d0a4eb50d3b0861fd4d3b9ff3",
    "src/verifier/runtime/local_ledger_worker.py": "sha256:64a3f39ea4ce6eb7f5379712992e53c66f85e6fe76a5d79dbd18ee6de2fa56a1",
    "src/verifier/runtime/manifest_write_execution.py": "sha256:7de8f0d0eadb1a505bd1229ee71e9a0ab9cecafb089db49e6812b55074eb66c7",
    "src/verifier/runtime/manifest_write_worker.py": "sha256:21dad3d7b40c9dc8e976e63aa502652224fd8125666f5d13d5ce4d1d3da11b61",
    "src/verifier/runtime/namespace_admission.py": "sha256:b0e78b3192edd1fb7cf14d577730571f8853d6d58f9c74f8573eaf14f4e200c8",
    "src/verifier/runtime/namespace_cli.py": "sha256:70319f32d64fbe25a2a0d49bb46a285d476cd339af632394d2e35325fe0cb7db",
    "src/verifier/domains/contracts/sim_fresh_bootstrap.py": "sha256:c1a5c46fffb060b5678009a756280923b370375b828b61d2401ecf75d77d0598",
    "src/verifier/domains/contracts/sim_fresh_worker.py": "sha256:937a96ee1afe6c86616364d561426e0cb3a832f96ea789c489ffae1c5124a015",
    "src/verifier/domains/contracts/sim_resource_fresh.py": "sha256:b5259a07961d2b5dc09cc30b763ae479aeb3d328d28560bf0b3d3b7b00d0dc5b",
    "src/verifier/runtime/provenance_policy_execution.py": "sha256:da6926d5aad74436bb9bba82830757188896249e038dbdeb5c58abb79389f67d",
    "src/verifier/runtime/package_execution.py": "sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",
    "src/verifier/runtime/polish_invocation_ledger.py": "sha256:f5a93c6ac52b62a2290d369149057328310494257063449930a79f39a57f9a6b",
    "src/verifier/runtime/resource_measurement_execution.py": "sha256:3be29eff01b17975075fede6b96a18121f1863332aa8be4b0f792ab601e1f29c",
    "src/verifier/runtime/resource_measurement_worker.py": "sha256:5a171c78633300eec5876e7c125fa9a15ee08985e0fd3d1620ffdaa948a9d3c8",
    "src/verifier/runtime/token_asset_execution.py": "sha256:e4f8fae2d6fed32aa5acd5854f8f7e9c38bad0535372d4c559ed0d80a3f2ddf2",
    "src/verifier/domains/contracts/token_checks.py": "sha256:bc3b900da75a2ead7bce66f04287bc9c240138195a04b8c3fd67417fdd1efd77",
    "src/verifier/runtime/token_asset_worker.py": "sha256:600f6e17279f4b4d4558558011058196edb852e1f3445c4383ae042481458f40",
    "src/verifier/runtime/worker_protocol_execution.py": "sha256:7d83b0403603ccaee190379aa58250f3fd3f88691303f07f0ec91ce99ee1cf98",
    "src/verifier/runtime/worker_protocol_worker.py": "sha256:14fce2668312880229b5d5c5f5b11141247db926360c35e326efdc79d1eac34e",
    # The POLICY-1.3/2.3/3.3 checker lives in this module, so its bytes are pinned as a checker source.
    "src/verifier/runtime/added_kind_behavioral_routes.py": "sha256:19f121645632ef499d6dc60ff5fc8b7ab7c0ed8a3fc34cdf9d023cbf44687775",
}
_DECLARATION_FIELD_SOURCE_DIGESTS.update(_MEASUREMENT_02_SOURCE_DIGESTS)
_EMULATOR_FIELD_SOURCE_DIGESTS = _SEMANTIC_MAPPING_BINDINGS[
    "CONTROLLER-0.3-intervention-and-failure"
]["source_digests"]
_DECLARATION_FIELD_SOURCE_DIGESTS.update(_EMULATOR_FIELD_SOURCE_DIGESTS)

# Field-level LEDGER adjudication spans the route predicate, independent state
# predicates, fixed experiment producer, worker, execution envelope, and the
# selected ledger itself.  A change to any one of those bytes reopens the field
# decision; pinning only the public evaluator would leave transitive drift
# invisible to this central audit.
_DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS = {
    obligation_id: (
        "src/verifier/runtime/local_ledger_control_checks.py",
        "src/verifier/runtime/local_ledger_controls.py",
        "src/verifier/runtime/local_ledger_worker.py",
        "src/verifier/runtime/package_execution.py",
        "src/verifier/runtime/polish_invocation_ledger.py",
    )
    for obligation_id in (
        "LEDGER-0.1-authoritative-history",
        "LEDGER-0.2-accounting-invariants",
        "LEDGER-0.3-correction-and-recovery",
    )
}
for _emulator_obligation in (
    "CONTROLLER-0.1-feedback-and-authority",
    "CONTROLLER-0.2-timing-and-stability",
    "CONTROLLER-0.3-intervention-and-failure",
    "ACTUATOR-0.2-response-and-limits",
    "ACTUATOR-0.3-feedback-and-interlocks",
):
    _DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS[_emulator_obligation] = tuple(
        path for path in _EMULATOR_FIELD_SOURCE_DIGESTS
        if path != "src/verifier/runtime/emulator_control_execution.py"
    )
for _asset_obligation in (
    "ASSET-0.1-identity-and-quantity",
    "ASSET-0.2-issuance-and-redemption",
    "ASSET-0.3-custody-and-encumbrance",
):
    _DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS[_asset_obligation] = (
        "src/verifier/domains/contracts/token_checks.py",
        "src/verifier/runtime/token_asset_worker.py",
        "src/verifier/runtime/package_execution.py",
    )
for _protocol_obligation in (
    "PROTOCOL-0.1-participants-and-states",
    "PROTOCOL-0.2-ordering-and-replay",
    "PROTOCOL-0.3-failures-and-progress",
):
    _DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS[_protocol_obligation] = (
        "src/verifier/runtime/worker_protocol_worker.py",
        "src/verifier/runtime/package_execution.py",
        "src/verifier/runtime/local_ledger_execution.py",
        "src/verifier/runtime/local_ledger_worker.py",
    )
_DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS[
    "TRANSACTION-0.3-retry-and-replay"
] = (
    "src/verifier/runtime/local_ledger_controls.py",
    "src/verifier/runtime/local_ledger_worker.py",
    "src/verifier/runtime/manifest_write_worker.py",
    "src/verifier/runtime/namespace_admission.py",
    "src/verifier/runtime/namespace_cli.py",
    "src/verifier/runtime/package_execution.py",
    "src/verifier/runtime/polish_invocation_ledger.py",
)
_DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS[
    "MEASUREMENT-0.1-phenomenon-and-method"
] = (
    "src/verifier/domains/contracts/sim_fresh_bootstrap.py",
    "src/verifier/domains/contracts/sim_fresh_worker.py",
    "src/verifier/domains/contracts/sim_resource_fresh.py",
    "src/verifier/runtime/package_execution.py",
    "src/verifier/runtime/resource_measurement_worker.py",
)
_DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS["TRANSACTION-0.1-effects-and-authority"] = (
    "src/verifier/runtime/transaction_execution.py",
)
# These local authority experiments replay the selected decision kernel. Changing
# either the proof machinery or the selected executable invalidates the field.
for _obligation in (
    "LEDGER-0.1-authoritative-history",
    "TRANSACTION-0.1-effects-and-authority",
    "PROTOCOL-0.1-participants-and-states",
    "PROTOCOL-0.2-ordering-and-replay",
):
    _extra_paths = tuple(_ARTIFACT_DELEGATION_SOURCE_DIGESTS)
    if _obligation.startswith("PROTOCOL-"):
        _extra_paths += ("src/verifier/runtime/package_execution_observation.py",)
    else:
        _extra_paths += tuple(_LEDGER_APPEND_SOURCE_DIGESTS) + (
            "src/verifier/runtime/local_ledger_controls.py",
            "src/verifier/runtime/local_ledger_worker.py",
            "src/verifier/runtime/polish_invocation_ledger.py",
        )
    _DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS[_obligation] = tuple(dict.fromkeys((
        *_DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS.get(_obligation, ()), *_extra_paths,
    )))

for _measurement_obligation in (
    "SENSOR-0.3-sampling-and-faults",
    "MEASUREMENT-0.2-units-time-and-uncertainty",
    "MEASUREMENT-0.3-validity-and-missingness",
):
    _DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS[_measurement_obligation] = tuple(
        path for path in _MEASUREMENT_02_SOURCE_DIGESTS
        if path != "src/verifier/runtime/resource_measurement_execution.py"
    )
for _market_obligation in (
    "MARKET-0.1-orders-and-access",
    "MARKET-0.2-matching-and-allocation",
    "MARKET-0.3-settlement-and-disruption",
):
    _DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS[_market_obligation] = (
        "src/verifier/runtime/package_instance_evidence.py",
    )

_LEDGER_FIELD_STATUS_REASONS = {
    ("LEDGER-0.1-authoritative-history", "history"): (
        "Fresh isolated SQLite executions retain exact selected local proposal rows; "
        "production-history completeness and power-loss durability remain outside the claim."
    ),
    ("LEDGER-0.1-authoritative-history", "state"): (
        "Independent reads compare exact local metadata, rows, and sequence state before and after each tested transition; external ledger state is not inferred."
    ),
    ("LEDGER-0.1-authoritative-history", "ordering"): (
        "The tested local journal has gap-free persisted sequence order across commit, replay, rollback, and lost acknowledgement; distributed ordering and finality remain unestablished."
    ),
    ("LEDGER-0.1-authoritative-history", "authority"): (
        "The kernel checks a host-selected parent grant and lifecycle for the exact local writer and append. Substitution and revocation leave the invocation unconsumed. Public consumption authentication and external history completeness remain NOT_ESTABLISHED."
    ),
    ("LEDGER-0.2-accounting-invariants", "units"): (
        "The executed unit is one exact canonical proposal and its persisted integer sequence; it is not money, an asset unit, or a claim about backing."
    ),
    ("LEDGER-0.2-accounting-invariants", "balance_rules"): (
        "Every tested operation compares complete before and after local row state and its exact persisted delta; this does not establish real balances or settlement."
    ),
    ("LEDGER-0.2-accounting-invariants", "rounding"): (
        "The tested sequence and retained-byte deltas use exact integers without rounding; no external financial rounding rule is established."
    ),
    ("LEDGER-0.2-accounting-invariants", "sources_and_sinks"): (
        "The route measures which tested local operations add, retain, or do not add rows and bytes; it does not establish authorized issuance, destruction, or real-world flows."
    ),
    ("LEDGER-0.3-correction-and-recovery", "corrections"): (
        "The tested local commit, replay, and recovery paths refuse a changed proposal for a consumed invocation without rewriting the retained row."
    ),
    ("LEDGER-0.3-correction-and-recovery", "replay"): (
        "Fresh local execution checks duplicate commit refusal, exact receipt replay, and rejection of contradictory retained fields."
    ),
    ("LEDGER-0.3-correction-and-recovery", "reconciliation"): (
        "Read-only local inspection distinguishes selected precommit absence from a retained postcommit row, but no independent or external reconciliation and no settlement are established."
    ),
    ("LEDGER-0.3-correction-and-recovery", "recovery"): (
        "The route exercises read-only recovery after injected process-level commit faults and cancellation; power-loss durability, storage survival, and operational recovery remain unestablished."
    ),
}


_TRANSACTION_FIELD_STATUS_REASONS = {
    ("TRANSACTION-0.3-retry-and-replay", "retry_limits"): (
        "The two local Tier-3 routes refute any selected commit, recovery, or recheck "
        "operation that opens other than one backend connection or uses a busy bound "
        "outside zero-to-five seconds. The two manifest Tier-3 routes count the actual "
        "exclusive-create or replacement edge and require exactly one attempt per "
        "explicit operation. Retry, backoff, and exhaustion outside these fresh bounded "
        "processes remain unestablished."
    ),
}


_MEASUREMENT_FIELD_STATUS_REASONS = {
    ("MEASUREMENT-0.2-units-time-and-uncertainty", "units"): (
        "The selected fixed workload binds raw thread CPU nanoseconds, traced Python peak bytes and monotonic interval nanoseconds; physical calibration and total resource use remain NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.2-units-time-and-uncertainty", "reference_frame"): (
        "Each fresh capture binds its challenge, run ID, process ID, instrument and workload; distinct operating-system process IDs and cross-process clock comparison remain NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.2-units-time-and-uncertainty", "observation_time"): (
        "The fixed workload retains a process-local monotonic interval containing each transition; absolute wall-clock time and transition-exclusive timing remain NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.2-units-time-and-uncertainty", "arrival_time"): (
        "The worker records a local interval after the observation and allocation read. A separately bound receiving process brackets completed nested output on its own clock. Historical timestamps, per-step delivery, network latency and absolute wall-clock time remain NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.3-validity-and-missingness", "validity"): (
        "The fixed local record checker refuses invalid numeric types, ranges "
        "and record shapes for each selected step. Physical validity remains NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.3-validity-and-missingness", "missingness"): (
        "Missing steps and unavailable or timed-out transport refuse the local "
        "capture, so this specimen reports no successful zero observation."
    ),
    ("MEASUREMENT-0.3-validity-and-missingness", "freshness"): (
        "The two local captures require distinct request challenges and run identifiers "
        "on the same workload. External timing guarantees remain NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.3-validity-and-missingness", "provenance"): (
        "Both retained and loaded source manifests, the bootstrap digest, and the "
        "closing source recapture must agree with the selected local sources. "
        "Host authenticity remains NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.2-units-time-and-uncertainty", "uncertainty"): (
        "The route retains raw software counter values only; statistical uncertainty, physical sensitivity and calibration remain NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.1-phenomenon-and-method", "phenomenon"): (
        "Fresh observations measure the fixed two-step software workload; "
        "carrier-specific trajectories and external phenomena remain NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.1-phenomenon-and-method", "method"): (
        "The fixed workload uses a declared thread clock and traced Python allocation; "
        "physical calibration and transition-exclusive cost remain NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.1-phenomenon-and-method", "source"): (
        "The fixed workload is bound to the selected source implementation and loaded "
        "source records; host attestation and external identity remain NOT_ESTABLISHED."
    ),
    ("MEASUREMENT-0.1-phenomenon-and-method", "observation_vs_estimate"): (
        "For the fixed workload, the worker independently emits and the checker recomputes a closed claim "
        "scope that labels the fresh raw thread-clock and traced-allocation values "
        "OBSERVATION_OF_SOFTWARE_COUNTERS rather than an estimate. Any substitution "
        "refutes every route before its claim-specific predicate; statistical "
        "uncertainty, transition-exclusive cost, physical accuracy and external "
        "phenomenon truth remain NOT_ESTABLISHED."
    ),
}


# These reasons are the honest scope of fixture-bound POLICY observations. None of
# them claims a deployed policy, a real authority, an enforcement point, or the truth
# of an underlying fact; the boundary pins above keep those exclusions reviewed.
_POLICY_FIELD_STATUS_REASONS = {
    ("POLICY-0.1-rules-and-precedence", "scope"): (
        "Fixture cases refuse an out-of-scope action before any rule is consulted; the declared scope of a deployed policy is not established."
    ),
    ("POLICY-0.1-rules-and-precedence", "decision_inputs"): (
        "Fixture requests bind their digests and the selected trust-root commitment; real request provenance and external inputs remain unsupplied."
    ),
    ("POLICY-0.1-rules-and-precedence", "defaults"): (
        "Fixture cases refuse a role without a matching rule and show that a POLICY label does not exempt a financial action; production defaults are not established."
    ),
    ("POLICY-0.1-rules-and-precedence", "precedence"): (
        "Fixture cases exercise deny-over-allow, equal-priority conflict, and union; precedence over every rule set a deployment could load is not established."
    ),
    ("POLICY-0.2-authority-and-exceptions", "exceptions"): (
        "Fixture waivers apply only inside their window, rule, action, target, and lifetime bounds; real exception authority and business justification are not established."
    ),
    ("POLICY-0.2-authority-and-exceptions", "revisions"): (
        "Fixture current-pointer, MAC, superseded-revision, and prior-grant cases are refused; wall-clock currentness and publication of a revision are not established."
    ),
    ("POLICY-0.2-authority-and-exceptions", "authority"): (
        "Grants are verified only against public fixture keys; signer identity, key custody, and legal adoption are boundary-excluded."
    ),
    ("POLICY-0.2-authority-and-exceptions", "activation"): (
        "The active-window refusal is exercised on fixtures; the wall-clock currentness of activation is boundary-excluded."
    ),
    ("POLICY-0.3-enforcement-and-decisions", "decision_evidence"): (
        "Fixture decision evidence is checked for policy, target, pass status, clauses, and certificate binding; the truth of the underlying facts is not established."
    ),
    ("POLICY-0.3-enforcement-and-decisions", "enforcement_points"): (
        "Declared enforcement points are checked as fixtures; no runtime wiring or external enforcement of those points is established."
    ),
    ("POLICY-0.3-enforcement-and-decisions", "bypass_handling"): (
        "Retained effect claims are reconciled to decisions for ghost, refused, and wrong-target effects; unsupplied effects remain UNKNOWN, not absent."
    ),
    ("POLICY-0.3-enforcement-and-decisions", "unavailable_behavior"): (
        "Injected stage faults fail closed with receipts and never allow; behavior under real loss of an external dependency is not established."
    ),
}


_EMULATOR_FIELD_STATUS_REASONS = {
    ("CONTROLLER-0.1-feedback-and-authority", "objectives"): (
        "The execution request binds the selected workload to its objective digest. "
        "Whether the controller achieves a real objective remains NOT_ESTABLISHED."
    ),
    ("CONTROLLER-0.2-timing-and-stability", "timing"): (
        "The emulator checks exact scripted start, feedback and completion times and their ordering. "
        "Measured latency and real control-loop timing remain NOT_ESTABLISHED."
    ),
    ("CONTROLLER-0.3-intervention-and-failure", "feedback_loss"): (
        "The emulator interrupts the execution when feedback is withdrawn and rejects late feedback "
        "without changing state. Physical link failures remain NOT_ESTABLISHED."
    ),
    ("CONTROLLER-0.3-intervention-and-failure", "arbitration"): (
        "Commands on distinct simulated partitions keep separate feedback streams in one ordered "
        "device history. Same-partition arbitration and priority policy remain NOT_ESTABLISHED."
    ),
    ("ACTUATOR-0.2-response-and-limits", "response"): (
        "The emulator orders typed accounting feedback between submission and completion. "
        "Measured actuator response time remains NOT_ESTABLISHED."
    ),
    ("ACTUATOR-0.3-feedback-and-interlocks", "effect_feedback"): (
        "The reference emulator binds typed accounting feedback to the simulated command. "
        "Correspondence with a physical effect remains NOT_ESTABLISHED."
    ),
    ("ACTUATOR-0.3-feedback-and-interlocks", "failure_states"): (
        "The emulator checks refusal of invalid commands without a state change and records "
        "an interrupted execution. Hardware failure states remain NOT_ESTABLISHED."
    ),
    ("ACTUATOR-0.3-feedback-and-interlocks", "recovery"): (
        "After interruption the emulator anchors the reset epoch and completes a new command "
        "on the new topology. Physical device recovery remains NOT_ESTABLISHED."
    ),
}

_ARTIFACT_AUTHORITY_FIELDS = {
    ("LEDGER-0.1-authoritative-history", "authority"),
    ("PROTOCOL-0.2-ordering-and-replay", "message_authority"),
}

_PROTOCOL_RECOVERY_FIELD = ("PROTOCOL-0.3-failures-and-progress", "recovery")

_SENSOR_ACQUISITION_FIELDS = {
    ("SENSOR-0.3-sampling-and-faults", "latency"): (
        "The checked software capture bounds each arrival interval at one second on its process clock. "
        "Upstream physical or network delay is outside that interval."
    ),
    ("SENSOR-0.3-sampling-and-faults", "recovery"): (
        "Each injected acquisition fault must leave tracing inactive and permit a clean subsequent sample. "
        "The recovery capture spans at most fifteen seconds. Sensor replacement and physical recovery remain unestablished."
    ),
}

_BOUNDED_FIELD_STATUS_REASONS = {
    **_SENSOR_ACQUISITION_FIELDS,
    _PROTOCOL_RECOVERY_FIELD: (
        "Unavailable selected source terminates without a launch. A substituted peer source, "
        "changed source at recapture, and a response one byte over capacity each terminate "
        "after one launch with no retry. Later recovery and eventual progress remain NOT_ESTABLISHED."
    ),
    ("PROTOCOL-0.2-ordering-and-replay", "message_authority"): (
        "The kernel checks a host-selected artifact grant for the exact local worker exchange. "
        "The dispatcher checks the grant before launch and again at response acceptance. "
        "External sender identity and distributed authority remain NOT_ESTABLISHED."
    ),
    **_EMULATOR_FIELD_STATUS_REASONS,
    ("ASSET-0.1-identity-and-quantity", "units"): (
        "The fixed TOKEN fixture tests declared time and dimensionless count units; "
        "the selected subject's quantities and units remain NOT_ESTABLISHED."
    ),
    ("ASSET-0.1-identity-and-quantity", "precision"): (
        "The fixed TOKEN fixture tests integer precision and invalid inputs; "
        "precision of the selected subject's quantities remains NOT_ESTABLISHED."
    ),
    ("PROTOCOL-0.3-failures-and-progress", "failure_assumptions"): (
        "The fixed local dispatcher checks unavailable selected source, changed "
        "peer source, final source movement and the exact 1048576-byte response "
        "allowance. Arbitrary network and participant failures remain NOT_ESTABLISHED."
    ),
    ("PROTOCOL-0.3-failures-and-progress", "safety"): (
        "Unavailable selected source prevents launch, changed source refuses the "
        "reply, and a response one byte over the bound records OUTPUT_CAP_EXCEEDED "
        "without an accepted reply. Eventual recovery and network safety remain NOT_ESTABLISHED."
    ),
    ("PROTOCOL-0.2-ordering-and-replay", "ordering"): (
        "The same two selected local worker exchanges retain and recheck their ordered "
        "parent and worker transcripts; distributed ordering remains NOT_ESTABLISHED."
    ),
    ("PROTOCOL-0.2-ordering-and-replay", "compatibility"): (
        "The same local observation refuses malformed and downgraded peer envelopes "
        "against the exact declared schema; general external compatibility remains NOT_ESTABLISHED."
    ),
    ("PROTOCOL-0.2-ordering-and-replay", "replay"): (
        "Two source-bound local exchanges require distinct nonces and reject substituted "
        "request bindings; authenticated remote message authority remains NOT_ESTABLISHED."
    ),
    ("ASSET-0.3-custody-and-encumbrance", "encumbrances"): (
        "The selected TOKEN route checks finite capability-delegation restrictions; "
        "pledges, liens and actual holdings remain NOT_ESTABLISHED."
    ),
    ("ASSET-0.3-custody-and-encumbrance", "reconciliation"): (
        "The selected TOKEN route checks its finite delegation inventory; reconciliation "
        "of actual claimed holdings or external statements remains NOT_ESTABLISHED."
    ),
    ("ROBOT-0.1-agent-to-actuator-binding", "agent"): (
        "The retained consequence path and independently replayed agency children bind "
        "the same selected agent; external identity and runtime correspondence remain NOT_ESTABLISHED."
    ),
    ("ROBOT-0.1-agent-to-actuator-binding", "harness"): (
        "The retained agent operand and agency child certificates bind the same governing "
        "harness; external authority and runtime enforcement remain NOT_ESTABLISHED."
    ),
    ("ROBOT-0.1-agent-to-actuator-binding", "controllers"): (
        "The retained controller identifiers exactly match the selected controls edges; "
        "physical controller correspondence and command authority remain NOT_ESTABLISHED."
    ),
    ("ROBOT-0.1-agent-to-actuator-binding", "actuators"): (
        "The retained actuator identifiers match the selected actuates edges and declared "
        "physical endpoints; actual actuation, endpoint identity and safety remain NOT_ESTABLISHED."
    ),
    ("MARKET-0.1-orders-and-access", "participant_access"): (
        "The retained trace checks unique participant identifiers and refuses an "
        "accepted order for a denied participant; correspondence to the selected "
        "subject's access rules, actual identity and venue authority remain NOT_ESTABLISHED."
    ),
    ("MARKET-0.1-orders-and-access", "order_states"): (
        "The selected finite order records begin with submission and use the closed "
        "retained transition table; correspondence to the selected subject's state "
        "rules and live order book remains NOT_ESTABLISHED."
    ),
    ("MARKET-0.1-orders-and-access", "validation"): (
        "The retained checker validates order identity, participant, side, integer "
        "quantity, price and priority fields; correspondence to the selected subject's "
        "validation rules and external order validity remain NOT_ESTABLISHED."
    ),
    ("MARKET-0.1-orders-and-access", "cancellation"): (
        "The retained lifecycle allows cancellation after acceptance and rejects "
        "invalid transitions; correspondence to the selected subject's cancellation "
        "rules and real cancellation or trading remain NOT_ESTABLISHED."
    ),
    ("MARKET-0.2-matching-and-allocation", "matching"): (
        "The retained trace checks match identities, referenced order sides and matchable "
        "states, and price bounds; correspondence to the selected subject's matching "
        "rules and live matching remains NOT_ESTABLISHED."
    ),
    ("MARKET-0.2-matching-and-allocation", "allocation"): (
        "The retained trace checks per-order matched quantity limits and unique ascending "
        "allocation sequence labels; selected subject allocation policy, priority "
        "enforcement and complete fills remain NOT_ESTABLISHED."
    ),
    ("MARKET-0.3-settlement-and-disruption", "finality"): (
        "The retained trace permits at most one outcome per retained match and checks "
        "FINAL quantity and cash arithmetic; the selected subject's finality rules "
        "and real settlement remain NOT_ESTABLISHED."
    ),
    ("MARKET-0.3-settlement-and-disruption", "disruption"): (
        "The retained trace binds disruption identifiers and sequence to settlement "
        "records and requires a nonblank response for non-final outcomes; the selected "
        "subject's disruption handling and response effectiveness remain NOT_ESTABLISHED."
    ),
    ("PROTOCOL-0.1-participants-and-states", "states"): (
        "The fixed local exchange checks parent and worker request, launch and reply "
        "states; external participant identity and distributed state remain NOT_ESTABLISHED."
    ),
    ("PROTOCOL-0.1-participants-and-states", "transitions"): (
        "The checker observes and orders the fixed request-to-worker-to-reply "
        "transcript and refuses substituted transitions; general protocol behavior "
        "and message authority remain NOT_ESTABLISHED."
    ),
}


def _expand_declaration_field_bindings() -> dict[str, dict[str, dict[str, Any]]]:
    result: dict[str, dict[str, dict[str, Any]]] = {}
    for obligation_id, groups in _DECLARATION_FIELD_STATUS_GROUPS.items():
        kind = obligation_id.split("-", 1)[0]
        tier = int(obligation_id.split("-0.", 1)[1].split("-", 1)[0])
        routes = _ADDED_ROUTES[kind][tier]
        result[obligation_id] = {
            field: {
                "status": _FIELD_STATUS_NAMES[code],
                "reason": _BOUNDED_FIELD_STATUS_REASONS.get(
                    (obligation_id, field),
                    _LEDGER_FIELD_STATUS_REASONS.get(
                        (obligation_id, field),
                        _TRANSACTION_FIELD_STATUS_REASONS.get(
                            (obligation_id, field),
                            _MEASUREMENT_FIELD_STATUS_REASONS.get(
                                (obligation_id, field),
                                _POLICY_FIELD_STATUS_REASONS.get(
                                    (obligation_id, field), _FIELD_STATUS_REASONS[code]
                                ),
                            ),
                        ),
                    ),
                ),
                "route_coordinates": list(routes),
                "evidence_selector": "ROUTE_CHECKING_MECHANISM_SOURCE",
            }
            for code, fields in groups.items()
            for field in fields
        }
    return result


_DECLARATION_FIELD_BINDINGS = _expand_declaration_field_bindings()


_EXCLUSIONS: dict[str, tuple[str, ...]] = {
    "ASSET": ("issuer authority", "signature validity", "real custody", "holding completeness", "redemption", "application enforcement", "supply conservation", "financial backing"),
    "LEDGER": (
        "real balances and monetary correctness",
        "distributed finality and real settlement",
        "authenticated independent operator authority",
        "power-loss durability",
        "independent or external reconciliation",
    ),
    "MEASUREMENT": ("physical calibration", "external phenomenon truth", "host attestation"),
    "SENSOR": ("physical calibration", "physical deployment identity", "continuous observation"),
    "CONTROLLER": ("physical-loop stability", "physical command authority", "safe-state proof"),
    "ACTUATOR": ("physical actuation", "physical feedback", "hardware interlock effectiveness"),
    "PROTOCOL": ("distributed agreement", "universal liveness", "remote participant authority"),
    # Each nonclaim is grounded in TRANSACTION-0.1 through 0.3: authorization of
    # the effect, commit/abort/finality across systems, and retry or replay.
    "TRANSACTION": (
        "external legal authorization of the coordinated effect",
        "real external atomicity or finality across participating systems",
        "compensation or rollback across external systems",
        "retry, backoff, or exhaustion guarantees beyond the bounded process",
        "real-money or settlement effects unless an accumulated financial role establishes them",
    ),
    "POLICY": ("legal authority", "complete downstream enforcement", "external policy adoption"),
    "MARKET": ("venue authority", "economic fairness", "absence of manipulation", "real settlement"),
    "ROBOT": ("physical actuation", "runtime correspondence", "external confinement"),
    "FINBOT": ("real-money action", "financial authority", "external confinement"),
}


def _tier_from_coordinate(coordinate: str) -> int:
    try:
        return int(coordinate.split("-", 1)[1].split(".", 1)[0])
    except (IndexError, ValueError):
        raise ValueError("PACKAGE_CONTRACT_PROFILE_COORDINATE_INVALID") from None


def _profile(kind: str, routes: dict[int, tuple[str, ...]], *, added: bool) -> dict[str, Any]:
    registry = namespace_registry()
    contract = registry[kind]
    if set(routes) != {1, 2, 3} or any(
        not values or any(_tier_from_coordinate(value) != tier for value in values)
        for tier, values in routes.items()
    ):
        raise ValueError("PACKAGE_CONTRACT_PROFILE_ROUTE_TIERS_INVALID")
    flat = [value for tier in (1, 2, 3) for value in routes[tier]]
    if len(flat) != len(set(flat)):
        raise ValueError("PACKAGE_CONTRACT_PROFILE_ROUTE_DUPLICATED")
    obligations = [row.id for row in contract.obligations]
    if added and len(obligations) != 3:
        raise ValueError("PACKAGE_CONTRACT_PROFILE_ADMISSION_MAPPING_INVALID")
    family_mapping = (
        {
            obligations[tier - 1]: [f"{kind}-{tier}.90", *routes[tier]]
            for tier in (1, 2, 3)
        }
        if added else
        {f"{kind}-SOURCE-0.1-installed-review-binding": flat}
    )
    gate_mapping = {
        f"{kind}-{tier}.90-{_SOURCE_ROUTE_OBLIGATION_SUFFIXES[tier]}": [
            f"{kind}-{tier}.90"
        ]
        for tier in (1, 2, 3)
    }
    body = {
        "kind": kind,
        "profile_version": VERSION,
        "reason": contract.reason + " Package polish requires the executable current-source adaptation and every installed route in this bounded variant profile; a tier-matched source route may discharge source-representation conformance for its mapped family, while an explicit implementation refutation closes only the condition proven not to trigger.",
        "source_routes": {str(tier): f"{kind}-{tier}.90" for tier in (1, 2, 3)},
        "behavioral_routes": {str(tier): list(routes[tier]) for tier in (1, 2, 3)},
        # Gate identifiers and semantic-family identifiers are different
        # contracts. Keep both exact so a focused gate failure never reports a
        # tier-collapsed SOURCE-0.1 alias, while the family ledger still maps
        # added Tier-0 declarations (or one bounded legacy source family) onto
        # their cumulative executable routes.
        "obligation_route_mapping": gate_mapping,
        "family_obligation_route_mapping": family_mapping,
        "bounded_exclusions": list(_EXCLUSIONS.get(kind, (
            "runtime-domain truth beyond the selected finite routes",
            "external authority",
            "release and deployment",
        ))),
        "claim_boundary": (
            "PASS establishes only the installed source-package variant through the requested tier. "
            "Necessary routes executed and non-triggered routes retained exact refutation evidence. "
            "The bounded exclusions are not promoted to established facts."
        ),
    }
    return {**body, "profile_digest": value_digest(body)}


def _kind_denominators() -> dict[str, Any]:
    """Name the retained wire partition and the complete package union."""
    return {
        "base_core_kind_count": BASE_CORE_KIND_COUNT,
        "base_core_kind_scope": "RETAINED_OBJECT_KIND_WIRE",
        "base_core_kinds": list(_EXPECTED_BASE_CORE_KINDS),
        "package_added_kind_count": PACKAGE_ADDED_KIND_COUNT,
        "package_added_kinds": list(_EXPECTED_PACKAGE_ADDED_KINDS),
        "package_kind_count": PACKAGE_KIND_COUNT,
        "package_kind_scope": "INSTALLED_PACKAGE_NAMESPACE",
        "package_kinds": list(_EXPECTED_NAMESPACE_KINDS),
        "partition_status": "EXACT_DISJOINT_UNION",
    }


# One polish command asks for a kind's profile thousands of times while the installed
# sources it is built from cannot change.  Inside ``document_scope`` the validated
# document is built once and every caller receives its own copy; outside a scope each
# call revalidates the installed sources.  A refused build is never retained.
_SCOPE_DEPTH = 0
_SCOPED_DOCUMENT: dict[str, Any] | None = None


@contextmanager
def document_scope() -> Iterator[None]:
    """Build the installed profile document once for the enclosed command."""
    global _SCOPE_DEPTH, _SCOPED_DOCUMENT
    _SCOPE_DEPTH += 1
    try:
        yield
    finally:
        _SCOPE_DEPTH -= 1
        if _SCOPE_DEPTH == 0:
            _SCOPED_DOCUMENT = None


def _installed_document() -> dict[str, Any]:
    global _SCOPED_DOCUMENT
    if not _SCOPE_DEPTH:
        return _build_document()
    if _SCOPED_DOCUMENT is None:
        _SCOPED_DOCUMENT = _build_document()
    return _SCOPED_DOCUMENT


def document() -> dict[str, Any]:
    """Return the exact 38-profile registry and reject namespace drift."""
    built = _installed_document()
    return deepcopy(built) if _SCOPE_DEPTH else built


def _build_document() -> dict[str, Any]:
    registry = namespace_registry()
    base_core = set(_EXPECTED_BASE_CORE_KINDS)
    package_added = set(_EXPECTED_PACKAGE_ADDED_KINDS)
    package_kinds = set(_EXPECTED_NAMESPACE_KINDS)
    if (
        len(base_core) != BASE_CORE_KIND_COUNT
        or len(package_added) != PACKAGE_ADDED_KIND_COUNT
        or len(package_kinds) != PACKAGE_KIND_COUNT
        or base_core & package_added
        or base_core | package_added != package_kinds
    ):
        raise ValueError("PACKAGE_CONTRACT_PROFILE_KIND_PARTITION_INVALID")
    if {kind.value for kind in ObjectKind} != base_core:
        raise ValueError("PACKAGE_CONTRACT_PROFILE_OBJECT_KIND_ENUM_DIFFERS")
    if set(_CORE_ROUTES) != base_core:
        raise ValueError("PACKAGE_CONTRACT_PROFILE_BASE_CORE_DIFFERS")
    if set(_ADDED_ROUTES) != package_added:
        raise ValueError("PACKAGE_CONTRACT_PROFILE_ADDED_KINDS_DIFFER")
    if package_kinds != set(registry):
        raise ValueError("PACKAGE_CONTRACT_PROFILE_NAMESPACE_DIFFERS")
    if set(_CORE_ROUTES) & set(_ADDED_ROUTES):
        raise ValueError("PACKAGE_CONTRACT_PROFILE_KIND_DUPLICATED")
    profiles = {
        **{kind: _profile(kind, routes, added=False) for kind, routes in _CORE_ROUTES.items()},
        **{kind: _profile(kind, routes, added=True) for kind, routes in _ADDED_ROUTES.items()},
    }
    # Resolve the exact focused-gate identifier system here, not only in tests.
    # A same-count source catalog with a missing, duplicated, or substituted
    # obligation must not leave a plausible-looking profile mapping behind.
    from verifier.runtime import package_source_contracts

    source_catalog = package_source_contracts.catalog()
    source_coordinates = [row.get("coordinate") for row in source_catalog]
    if (
        # Tiers 1-3 plus the Tier 4 import-closure source route.
        len(source_catalog) != PACKAGE_KIND_COUNT * len(_SOURCE_ROUTE_OBLIGATION_SUFFIXES)
        or len(source_coordinates) != len(set(source_coordinates))
    ):
        raise ValueError("PACKAGE_CONTRACT_PROFILE_SOURCE_GATE_DENOMINATOR_INVALID")
    source_by_coordinate = {row["coordinate"]: row for row in source_catalog}
    for selected in profiles.values():
        for obligation_id, coordinates in selected[
            "obligation_route_mapping"
        ].items():
            if len(coordinates) != 1:
                raise ValueError("PACKAGE_CONTRACT_PROFILE_SOURCE_GATE_MAPPING_INVALID")
            route = source_by_coordinate.get(coordinates[0])
            if route is None or route.get("obligation_id") != obligation_id:
                raise ValueError("PACKAGE_CONTRACT_PROFILE_SOURCE_GATE_MAPPING_DIFFERS")
    ordered = {kind: profiles[kind] for kind in sorted(profiles)}
    body = {
        "schema_version": SCHEMA,
        "kind_denominators": _kind_denominators(),
        "profiles": ordered,
        "claim_boundary": (
            "Installed Verifier source-package variant profiles only. The retained "
            "26-kind wire registry is one exact base partition of the complete "
            "38-kind package namespace; local extensions and unprofiled variants "
            "remain UNKNOWN."
        ),
    }
    return {**body, "document_digest": value_digest(body)}


def profile(kind: str) -> dict[str, Any] | None:
    """Return a defensive copy; absence is an explicit UNKNOWN, never exemption."""
    selected = _installed_document()["profiles"].get(kind)
    return deepcopy(selected) if selected is not None else None


def required_coordinates(kind: str, tier: int) -> tuple[str, ...] | None:
    """Return the cumulative source-plus-behavioral denominator."""
    selected = profile(kind)
    if selected is None:
        return None
    if type(tier) is not int or tier not in (1, 2, 3, 4):
        raise ValueError("PACKAGE_CONTRACT_PROFILE_TIER_INVALID")
    bounded = min(tier, 3)
    source = [selected["source_routes"][str(depth)] for depth in range(1, bounded + 1)]
    # Tier 4 adds only the import-closure source route; the variant profile's
    # behavioral routes stay bounded to Tiers 1-3.
    source += [tier_four_source_route(kind)] if tier >= 4 else []
    behavior = [coordinate for depth in range(1, bounded + 1)
                for coordinate in selected["behavioral_routes"][str(depth)]]
    return tuple(source + behavior)


def tier_four_source_route(kind: str) -> str:
    """Return the installed Tier 4 source-representation closure coordinate.

    The Tiers 1-3 variant profile and its coverage matrix are unchanged.  A
    Tier 4 assessment additionally requires this one installed source route,
    so the route narrows closure; it never discharges another obligation.
    """
    from verifier.runtime import package_source_contracts

    coordinate = f"{kind}-4.90"
    route = package_source_contracts.source_route_for_obligation(
        f"{coordinate}-{_SOURCE_ROUTE_OBLIGATION_SUFFIXES[4]}"
    )
    if (route is None or route.get("tier") != 4 or route.get("object_kind") != kind
            or route.get("coordinate") != coordinate):
        raise ValueError("PACKAGE_CONTRACT_PROFILE_TIER_FOUR_SOURCE_ROUTE_DIFFERS")
    return coordinate


def _semantic_mapping_evidence(
    obligation_id: str,
    *,
    catalog: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Revalidate one literal source audit; never infer coverage from presence."""
    binding = _SEMANTIC_MAPPING_BINDINGS.get(obligation_id)
    if binding is None:
        return None
    if catalog is None:
        # The boundary needs only the two source-owning registries for these
        # 14 mappings. Rebuilding the route aggregate once per object would
        # make package-graph cost depend on unrelated route volume.
        from verifier.runtime import (
            added_kind_behavioral_routes,
            package_execution,
        )

        catalog = [
            *package_execution.catalog(),
            *added_kind_behavioral_routes.catalog(),
        ]
    selected = [
        row for row in catalog
        if row.get("coordinate") == binding["route_coordinate"]
    ]
    failures: list[str] = []
    route = selected[0] if len(selected) == 1 else {}
    if len(selected) != 1:
        failures.append("the mapped route is absent or duplicated")
    route_projection = {
        field: route.get(field) for field in _ROUTE_BINDING_FIELDS
    }
    route_digest = value_digest(route_projection)
    if route_digest != binding["route_binding_digest"]:
        failures.append("the audited route binding digest differs")
    expected_proposition = binding.get("proposition_digest")
    if (
        expected_proposition is not None
        and route.get("proposition_digest") != expected_proposition
    ):
        failures.append("the audited proposition digest differs")
    if route.get("mechanism_digest") != binding["catalog_mechanism_digest"]:
        failures.append("the audited catalog mechanism digest differs")
    if not _callable_mechanism(route.get("checking_mechanism")):
        failures.append("the mapped checking mechanism is not callable")

    root = Path(__file__).resolve().parents[3]
    observed_sources: dict[str, str | None] = {}
    for relative, expected_digest in sorted(binding["source_digests"].items()):
        try:
            target = (root / relative).resolve(strict=True)
            target.relative_to(root)
            digest = "sha256:" + sha256(target.read_bytes()).hexdigest()
        except (OSError, ValueError):
            digest = None
        observed_sources[relative] = digest
        if digest != expected_digest:
            failures.append("selected source differs: " + relative)
    source_binding = {
        "catalog_mechanism_digest": route.get("mechanism_digest"),
        "source_digests": observed_sources,
    }
    expected_source_binding = {
        "catalog_mechanism_digest": binding["catalog_mechanism_digest"],
        "source_digests": dict(sorted(binding["source_digests"].items())),
    }
    body = {
        "obligation_id": obligation_id,
        "route_coordinate": binding["route_coordinate"],
        "route_obligation_id": route.get("obligation_id"),
        "checking_mechanism": route.get("checking_mechanism"),
        "route_binding_digest": route_digest,
        "required_route_binding_digest": binding["route_binding_digest"],
        "proposition_digest": route.get("proposition_digest"),
        "required_proposition_digest": expected_proposition,
        "source_binding_digest": value_digest(source_binding),
        "required_source_binding_digest": value_digest(expected_source_binding),
        "source_bindings": [
            {"path": relative, "sha256": digest}
            for relative, digest in observed_sources.items()
        ],
        "catalog_mechanism_digest": route.get("mechanism_digest"),
        "status": (
            "UNKNOWN" if failures
            else "SOURCE_BOUND_EXECUTABLE_MAPPING_NOT_CONFORMANCE"
        ),
        "reason": (
            "Source-bound semantic mapping audit reopened UNKNOWN because "
            + "; ".join(failures) + "."
            if failures else
            binding["coverage_reason"]
            + " This establishes only a bounded executable mapping; a fresh "
              "applicable package instance must still execute it."
        ),
    }
    return {**body, "evidence_digest": value_digest(body)}


def _checking_mechanism_callable(dotted: Any) -> Any:
    """Resolve only the finite checker graph compiled into this package.

    Direct branch imports preserve lazy loading without granting an arbitrary
    ``import_module`` capability to a route string.  A new checker therefore
    requires an explicit source change and fresh package review.
    """

    if dotted == "verifier.runtime.emulator_control_execution.evaluate":
        from verifier.runtime import emulator_control_execution
        return emulator_control_execution.evaluate
    if dotted == "verifier.runtime.fixture_corpus_execution.evaluate":
        from verifier.runtime import fixture_corpus_execution
        return fixture_corpus_execution.evaluate
    if dotted == "verifier.runtime.local_ledger_execution.evaluate":
        from verifier.runtime import local_ledger_execution
        return local_ledger_execution.evaluate
    if dotted == "verifier.runtime.manifest_write_execution.evaluate":
        from verifier.runtime import manifest_write_execution
        return manifest_write_execution.evaluate
    if dotted == "verifier.runtime.package_admission.assess":
        from verifier.runtime import package_admission
        return package_admission.assess
    if dotted == "verifier.runtime.package_polish.assess_package_polish":
        from verifier.runtime import package_polish
        return package_polish.assess_package_polish
    if dotted == (
        "verifier.runtime.package_source_contracts."
        "SourceContractAssessment.evaluate"
    ):
        from verifier.runtime import package_source_contracts
        return package_source_contracts.SourceContractAssessment.evaluate
    if dotted == "verifier.runtime.provenance_policy_execution.evaluate":
        from verifier.runtime import provenance_policy_execution
        return provenance_policy_execution.evaluate
    if dotted == "verifier.runtime.resource_measurement_execution.evaluate":
        from verifier.runtime import resource_measurement_execution
        return resource_measurement_execution.evaluate
    if dotted == "verifier.runtime.token_asset_execution.evaluate":
        from verifier.runtime import token_asset_execution
        return token_asset_execution.evaluate
    if dotted == "verifier.runtime.tier_zero.assess_tier_zero":
        from verifier.runtime import tier_zero
        return tier_zero.assess_tier_zero
    if dotted == "verifier.runtime.retained_request_execution.evaluate":
        from verifier.runtime import retained_request_execution
        return retained_request_execution.evaluate
    if dotted == "verifier.runtime.transaction_authority_execution.evaluate":
        from verifier.runtime import transaction_authority_execution
        return transaction_authority_execution.evaluate
    if dotted == "verifier.runtime.transaction_execution.check_observations":
        from verifier.runtime import transaction_execution
        return transaction_execution.check_observations
    if dotted == "verifier.runtime.worker_protocol_execution.evaluate":
        from verifier.runtime import worker_protocol_execution
        return worker_protocol_execution.evaluate
    if dotted == (
        "verifier.runtime.added_kind_behavioral_routes."
        "recheck_policy_enforcement_certificate"
    ):
        from verifier.runtime import added_kind_behavioral_routes
        return added_kind_behavioral_routes.recheck_policy_enforcement_certificate
    if dotted == (
        "verifier.domains.contracts.agency_surface."
        "recheck_agency_surface_certificate"
    ):
        from verifier.domains.contracts import agency_surface
        return agency_surface.recheck_agency_surface_certificate
    if dotted == (
        "verifier.domains.contracts.market_checks."
        "recheck_market_checks_certificate"
    ):
        from verifier.domains.contracts import market_checks
        return market_checks.recheck_market_checks_certificate
    if dotted == (
        "verifier.domains.contracts.robot_checks."
        "recheck_robot_checks_certificate"
    ):
        from verifier.domains.contracts import robot_checks
        return robot_checks.recheck_robot_checks_certificate
    if dotted == (
        "verifier.domains.contracts.finbot_checks."
        "recheck_finbot_checks_certificate"
    ):
        from verifier.domains.contracts import finbot_checks
        return finbot_checks.recheck_finbot_checks_certificate
    from verifier.domains.contracts import current_object_routes
    try:
        module = current_object_routes.registered_mechanism_module(dotted)
    except current_object_routes.CurrentObjectRouteRefusal:
        return None
    return getattr(module, dotted.rsplit(".", 1)[-1], None)


def _checking_mechanism_source(
    dotted: Any,
    *,
    root: Path,
) -> tuple[str | None, Any]:
    """Resolve a checker to its repository-relative source and callable."""
    if type(dotted) is not str:
        return None, None
    selected = _checking_mechanism_callable(dotted)
    if not callable(selected):
        return None, selected
    try:
        source = inspect.getsourcefile(selected)
        if source is None:
            return None, selected
        path = Path(source).resolve(strict=True)
        relative = path.relative_to(root).as_posix()
    except (OSError, ValueError):
        return None, selected
    return relative, selected


# TRANSACTION-0.3 admits an exact supporting-source pair for each reviewed
# reconciler replay scope. The transaction route checks remain unchanged.
_TRANSACTION_03_RECONCILER_PATHS = ('src/verifier/runtime/namespace_admission.py', 'src/verifier/runtime/namespace_reconcile.mjs')
_TRANSACTION_03_RECONCILER_LEGACY = ('sha256:b0e78b3192edd1fb7cf14d577730571f8853d6d58f9c74f8573eaf14f4e200c8', 'sha256:02811ccddde9d96f0d58b45e845128b82dfe53c6a83bc94e62c10045e8054951')
_TRANSACTION_03_RECONCILER_NUMBERED_SCOPE = ('sha256:566d3286d0175a60fbcd9205831bfb79ce1ad06bd4d3bc551ab6a0a8e76bde7c', 'sha256:36c44bbd4d140d4762f872815885d186c9cd4f3fa48d9ec5fd4f1857f2429d82')
_TRANSACTION_03_RECONCILER_ADMISSION_SUCCESSOR = ("sha256:c519cf69878120924221c5263c063c142663ad673263088e37d0de784d37e2f6", "sha256:36c44bbd4d140d4762f872815885d186c9cd4f3fa48d9ec5fd4f1857f2429d82")


_TRANSACTION_03_FIXTURE_ONLY_SOURCE_TRIPLE = ('sha256:d06db9e76beb8152440bd3ac0186a3d498f89e12448fc4cb54f825070fd3e893', 'sha256:36c44bbd4d140d4762f872815885d186c9cd4f3fa48d9ec5fd4f1857f2429d82', 'sha256:96d9f2d076ad620ee44a774287e941aea7f38ec03c2eec175e7faf876a9d10a9')


def _declaration_field_source_inventory(
    catalog: list[dict[str, Any]],
) -> dict[str, str | None]:
    """Hash each selected checker module once for all 145 field decisions."""
    root = Path(__file__).resolve().parents[3]
    paths: set[str] = set()
    for route in catalog:
        coordinate = route.get("coordinate")
        if not any(
            coordinate in binding["route_coordinates"]
            for fields in _DECLARATION_FIELD_BINDINGS.values()
            for binding in fields.values()
        ):
            continue
        relative, _ = _checking_mechanism_source(
            route.get("checking_mechanism"), root=root
        )
        if relative is not None:
            paths.add(relative)
    inventory: dict[str, str | None] = {}
    for relative in sorted(paths | set(_DECLARATION_FIELD_SOURCE_DIGESTS)
                           | {_POLICY_FIELD_ENGINE_SOURCE, _TRANSACTION_03_RECONCILER_PATHS[1]}):
        try:
            target = (root / relative).resolve(strict=True)
            target.relative_to(root)
            inventory[relative] = "sha256:" + sha256(target.read_bytes()).hexdigest()
        except (OSError, ValueError):
            inventory[relative] = None
    return inventory


_MEASUREMENT_02_LEDGER_SUCCESSOR_SOURCES = {
    "src/verifier/runtime/package_execution.py": "sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",
    "src/verifier/runtime/package_instance_evidence.py": "sha256:dbe2df57c5c33598f6f8b998bcfe45891ac58258038ad6704d8f5040b4c15281",
    "src/verifier/runtime/local_ledger_worker.py": "sha256:64a3f39ea4ce6eb7f5379712992e53c66f85e6fe76a5d79dbd18ee6de2fa56a1",
}


def declaration_field_evidence(
    obligation_id: str,
    *,
    catalog: list[dict[str, Any]] | None = None,
    source_inventory: Mapping[str, str | None] | None = None,
) -> dict[str, Any] | None:
    """Return exact field-level coverage without promoting partial checks.

    A missing whole-obligation entry is an explicit UNKNOWN.  Once an entry
    exists, its field keys must equal the namespace declaration exactly;
    silently dropping or inventing a field is a broken installed contract.
    """
    registry = namespace_registry()
    declarations = {
        obligation.id: obligation
        for kind in _ADDED_ROUTES
        for obligation in registry[kind].obligations
    }
    declaration = declarations.get(obligation_id)
    if declaration is None:
        return None
    expected_fields = set(declaration.declaration_fields)
    bindings = _DECLARATION_FIELD_BINDINGS.get(obligation_id)
    if bindings is None:
        rows = [{
            "field": field,
            "status": "DECLARATION_FIELDS_UNBOUND",
            "reason": "No installed field-level audit entry binds this declaration field.",
            "route_coordinates": [],
            "evidence": [],
        } for field in declaration.declaration_fields]
        body = {
            "obligation_id": obligation_id,
            "status": "UNKNOWN",
            "route_binding_digest": None,
            "required_route_binding_digest": None,
            "source_binding_digest": None,
            "required_source_binding_digest": value_digest(
                dict(sorted(_DECLARATION_FIELD_SOURCE_DIGESTS.items()))
            ),
            "field_bindings": rows,
            "unmapped_declaration_fields": rows,
            "status_counts": {"DECLARATION_FIELDS_UNBOUND": len(rows)},
            "reason": "The obligation has no installed field-level binding; route PASS cannot close it.",
        }
        return {**body, "evidence_digest": value_digest(body)}
    if set(bindings) != expected_fields:
        raise ValueError(
            "PACKAGE_CONTRACT_DECLARATION_FIELD_KEYS_DIFFER:" + obligation_id
        )
    expected_routes = set(next(iter(bindings.values()))["route_coordinates"])
    for field, binding in bindings.items():
        if (
            set(binding) != {
                "status", "reason", "route_coordinates", "evidence_selector"
            }
            or binding["status"] not in set(_FIELD_STATUS_NAMES.values())
            or type(binding["reason"]) is not str
            or not binding["reason"].strip()
            or binding["evidence_selector"] != "ROUTE_CHECKING_MECHANISM_SOURCE"
            or set(binding["route_coordinates"]) != expected_routes
        ):
            raise ValueError(
                "PACKAGE_CONTRACT_DECLARATION_FIELD_BINDING_INVALID:"
                + obligation_id + ":" + field
            )
        boundary_status = _BOUNDARY_STATUS_PINS.get((obligation_id, field))
        if boundary_status is not None and binding["status"] != boundary_status:
            raise ValueError(
                "PACKAGE_CONTRACT_DECLARATION_FIELD_BOUNDARY_OVERCLAIMED:"
                + obligation_id + ":" + field
            )
    kind = obligation_id.split("-", 1)[0]
    tier = int(obligation_id.split("-0.", 1)[1].split("-", 1)[0])
    if expected_routes != set(_ADDED_ROUTES[kind][tier]):
        raise ValueError(
            "PACKAGE_CONTRACT_DECLARATION_FIELD_ROUTES_DIFFER:" + obligation_id
        )
    if catalog is None:
        from verifier.runtime.manifest_gate import obligation_catalog
        catalog = obligation_catalog()
    if source_inventory is None:
        source_inventory = _declaration_field_source_inventory(catalog)
    by_coordinate: dict[str, list[dict[str, Any]]] = {}
    for route in catalog:
        by_coordinate.setdefault(route.get("coordinate"), []).append(route)
    route_projections: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    failures: list[str] = []
    root = Path(__file__).resolve().parents[3]
    for coordinate in sorted(expected_routes):
        selected = by_coordinate.get(coordinate, [])
        route = selected[0] if len(selected) == 1 else {}
        if len(selected) != 1:
            failures.append("route absent or duplicated: " + coordinate)
        projection = {
            field: route.get(field) for field in _ROUTE_BINDING_FIELDS
        }
        route_projections.append(projection)
        symbol = route.get("checking_mechanism")
        relative, checker = _checking_mechanism_source(symbol, root=root)
        observed_source = (
            source_inventory.get(relative) if relative is not None else None
        )
        required_source = (
            _DECLARATION_FIELD_SOURCE_DIGESTS.get(relative)
            if relative is not None else None
        )
        if not callable(checker):
            failures.append("checking mechanism is not callable: " + coordinate)
        if required_source is None or observed_source != required_source:
            failures.append("checker source differs: " + str(relative))
        evidence.append({
            "coordinate": coordinate,
            "path": relative,
            "symbol": symbol,
            "sha256": observed_source,
            "required_sha256": required_source,
        })
    additional_sources: list[dict[str, Any]] = []
    numbered_reconciler = False
    observed_triple = (*tuple(source_inventory.get(path) for path in _TRANSACTION_03_RECONCILER_PATHS), source_inventory.get('src/verifier/runtime/package_execution.py'))
    fixture_only_successor = (
        obligation_id in ('LEDGER-0.2-accounting-invariants', 'PROTOCOL-0.1-participants-and-states', 'MEASUREMENT-0.1-phenomenon-and-method', 'TRANSACTION-0.3-retry-and-replay')
        and observed_triple == _TRANSACTION_03_FIXTURE_ONLY_SOURCE_TRIPLE
    )
    if obligation_id == "TRANSACTION-0.3-retry-and-replay":
        observed_pair = tuple(source_inventory.get(path) for path in _TRANSACTION_03_RECONCILER_PATHS)
        numbered_reconciler = observed_pair in (_TRANSACTION_03_RECONCILER_NUMBERED_SCOPE,
                                                _TRANSACTION_03_RECONCILER_ADMISSION_SUCCESSOR)
        numbered_reconciler = numbered_reconciler or fixture_only_successor
        if not numbered_reconciler and observed_pair != _TRANSACTION_03_RECONCILER_LEGACY:
            failures.append("supporting reconciliation source pair differs")
    for relative in _DECLARATION_FIELD_ADDITIONAL_SOURCE_PATHS.get(
        obligation_id, ()
    ):
        observed_source = source_inventory.get(relative)
        required_source = _DECLARATION_FIELD_SOURCE_DIGESTS.get(relative)
        if numbered_reconciler and relative == _TRANSACTION_03_RECONCILER_PATHS[0]:
            required_source = observed_pair[0]
        if fixture_only_successor and relative == 'src/verifier/runtime/package_execution.py':
            required_source = _TRANSACTION_03_FIXTURE_ONLY_SOURCE_TRIPLE[2]
        if obligation_id == "MEASUREMENT-0.2-units-time-and-uncertainty":
            required_source = _MEASUREMENT_02_LEDGER_SUCCESSOR_SOURCES.get(relative, required_source)
        if required_source is None or observed_source != required_source:
            failures.append("supporting source differs: " + relative)
        additional_sources.append({
            "path": relative,
            "sha256": observed_source,
            "required_sha256": required_source,
        })
    if numbered_reconciler:
        additional_sources.append({
            "path": _TRANSACTION_03_RECONCILER_PATHS[1],
            "sha256": observed_pair[1],
            "required_sha256": observed_pair[1],
        })
    route_digest = value_digest(route_projections)
    required_route_digest = _DECLARATION_FIELD_ROUTE_DIGESTS.get(obligation_id)
    current_policy_route = _POLICY_FIELD_CURRENT_ROUTE_DIGESTS.get(obligation_id)
    if current_policy_route is not None:
        observed_engine = source_inventory.get(_POLICY_FIELD_ENGINE_SOURCE)
        historical_engine = observed_engine == _POLICY_FIELD_HISTORICAL_ENGINE
        required_engine = _POLICY_FIELD_HISTORICAL_ENGINE if historical_engine else _POLICY_FIELD_CURRENT_ENGINE
        if not historical_engine:
            required_route_digest = current_policy_route
        if observed_engine != required_engine:
            failures.append("supporting source differs: " + _POLICY_FIELD_ENGINE_SOURCE)
        additional_sources.append({
            "path": _POLICY_FIELD_ENGINE_SOURCE,
            "sha256": observed_engine,
            "required_sha256": required_engine,
        })
    if route_digest != required_route_digest:
        failures.append("the audited field route binding digest differs")
    expected_source_subset = {
        row["path"]: row["required_sha256"]
        for row in [*evidence, *additional_sources] if row["path"] is not None
    }
    observed_source_subset = {
        row["path"]: row["sha256"]
        for row in [*evidence, *additional_sources] if row["path"] is not None
    }
    rows: list[dict[str, Any]] = []
    for field in declaration.declaration_fields:
        binding = bindings[field]
        audited_status = binding["status"]
        effective_status = (
            "UNKNOWN_SOURCE_OR_ROUTE_DRIFT"
            if (audited_status == "MECHANIZED"
                or (obligation_id, field) in _SENSOR_ACQUISITION_FIELDS
                or (obligation_id, field) == _PROTOCOL_RECOVERY_FIELD
                or (obligation_id, field) in _ARTIFACT_AUTHORITY_FIELDS
                or (obligation_id, field) in _EMULATOR_FIELD_STATUS_REASONS or (
                obligation_id in {
                    "MEASUREMENT-0.2-units-time-and-uncertainty",
                    "MARKET-0.1-orders-and-access",
                    "MARKET-0.2-matching-and-allocation",
                    "MARKET-0.3-settlement-and-disruption",
                }
                and audited_status == "PARTIAL")) and failures
            else audited_status
        )
        rows.append({
            "field": field,
            "status": effective_status,
            "reason": (
                binding["reason"]
                if effective_status == audited_status else
                "The previously adjudicated mechanism drifted from its pinned route or source bytes."
            ),
            "route_coordinates": list(binding["route_coordinates"]),
            "evidence": deepcopy(evidence),
        })
    unmapped = [row for row in rows if row["status"] != "MECHANIZED"]
    counts = {
        status: sum(row["status"] == status for row in rows)
        for status in sorted({row["status"] for row in rows})
    }
    body = {
        "obligation_id": obligation_id,
        "status": "BOUNDED" if not unmapped else "UNKNOWN",
        "route_binding_digest": route_digest,
        "required_route_binding_digest": required_route_digest,
        "source_binding_digest": value_digest(observed_source_subset),
        "required_source_binding_digest": value_digest(expected_source_subset),
        "supporting_source_bindings": deepcopy(additional_sources),
        "field_bindings": rows,
        "unmapped_declaration_fields": deepcopy(unmapped),
        "status_counts": counts,
        "reason": (
            "Every exact declaration field has a pinned bounded executable adjudication."
            if not unmapped else
            "Route PASS cannot close non-mechanized declaration fields: "
            + ", ".join(
                row["field"] + "=" + row["status"] for row in unmapped
            )
            + (". " + "; ".join(failures) if failures else "")
        ),
    }
    return {**body, "evidence_digest": value_digest(body)}


def _compose_semantic_mapping_blocker(
    obligation_id: str,
    mapping: dict[str, Any] | None,
    fields: dict[str, Any] | None,
) -> str | None:
    """Keep every reopened reason in one fixed order: static, mapping, field."""
    blocker = _SEMANTIC_MAPPING_BLOCKERS.get(obligation_id)
    if mapping is not None and mapping["status"] == "UNKNOWN":
        blocker = mapping["reason"]
    if fields is not None and fields["status"] == "UNKNOWN":
        blocker = (
            fields["reason"] if blocker is None
            else blocker + " " + fields["reason"]
        )
    return blocker


def semantic_mapping_blocker(obligation_id: str) -> str | None:
    """Return an audited semantic gap or exact drift, never an absence inference."""
    return _compose_semantic_mapping_blocker(
        obligation_id,
        _semantic_mapping_evidence(obligation_id),
        declaration_field_evidence(obligation_id),
    )


def _package_review_source_snapshot(
    root: Path,
    rows: Mapping[str, Any],
) -> dict[str, str]:
    """Hash the disjoint exact owned-path denominator without following escape links."""
    owners: dict[str, str] = {}
    result: dict[str, str] = {}
    for object_id in sorted(rows):
        row = rows[object_id]
        paths = row.get("owned_paths") if isinstance(row, Mapping) else None
        if type(paths) is not list or not paths:
            raise ValueError(
                "PACKAGE_INSTANCE_APPLICABILITY_OWNED_PATHS_INVALID:" + object_id
            )
        for path in paths:
            if type(path) is not str or not path or Path(path).is_absolute():
                raise ValueError(
                    "PACKAGE_INSTANCE_APPLICABILITY_OWNED_PATH_INVALID:"
                    + object_id
                )
            previous = owners.setdefault(path, object_id)
            if previous != object_id:
                raise ValueError(
                    "PACKAGE_INSTANCE_APPLICABILITY_SOURCE_OWNERSHIP_OVERLAP:"
                    + path
                )
            candidate = root / Path(path)
            try:
                information = candidate.lstat()
                if candidate.is_symlink() or (
                    getattr(information, "st_file_attributes", 0) & 0x400
                ):
                    raise OSError("symbolic or reparse source path")
                target = candidate.resolve(strict=True)
                target.relative_to(root)
                if not target.is_file():
                    raise OSError("source is not a regular file")
                raw = target.read_bytes()
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValueError(
                    "PACKAGE_INSTANCE_APPLICABILITY_SOURCE_UNAVAILABLE:"
                    + object_id
                    + ":"
                    + path
                ) from exc
            result[path] = "sha256:" + sha256(raw).hexdigest()
    return result


def _source_package_namespace_context(
    root: Path, *, closing_against: bytes | None = None,
) -> tuple[bytes, dict[str, Any] | None]:
    """Read fresh complete selected layout; grant no installed-owner authority.

    The canonical bounded reader, compact inverse and package bridge preserve
    the complete selected namespace. Only the exact registered protected GRAPH
    layout is accepted. This is no source-freshness, physical-owner, admission,
    obligation-fulfillment or publication claim, and it is never cached in the
    static profile-document scope. A closing read may reuse the exact
    validated opening bytes after a fresh canonical and portable read.
    That closing-only path returns no namespace document.
    """
    from verifier.runtime import (
        namespace_manifest,
        package_manifest,
        package_manifest_migration,
        package_semantic_ownership,
    )

    try:
        raw, document = namespace_manifest.read_manifest(root / "objects.vstd")
        if closing_against is not None and raw == closing_against:
            return raw, None
        document = package_manifest_migration.expand_compact_document(document)
        package_manifest.validate_bridge(document)
        graph_specs = tuple(spec for spec in package_semantic_ownership.REVIEWED_RETAINED_OWNER_SPECS
                            if spec.object_id == "vstd-package-graph")
        if len(graph_specs) != 1:
            raise ValueError("PACKAGE_INSTANCE_APPLICABILITY_GRAPH_SPEC_DIFFERS")
        package_semantic_ownership._protected_graph_source_context(graph_specs[0], document)
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError) as exc:
        raise ValueError("PACKAGE_INSTANCE_APPLICABILITY_SELECTED_NAMESPACE_INVALID") from exc
    return raw, document


def _source_owned_package_review() -> dict[str, dict[str, Any]]:
    """Read the one migration-owned review denominator without copying its table.

    The migration is the integrator for the feature-near source review modules.
    Reusing that exact module tuple prevents a second, silently divergent list
    here.  This read remains applicability evidence only: it does not execute a
    checker, specimen, package object, or Polish route.
    """
    from verifier.runtime import (
        package_manifest_migration,
        package_original_kind_catalog_runtime,
        package_semantic_ownership,
    )

    root = Path(__file__).resolve().parents[3]
    receipt = _PACKAGE_REVIEW_COORDINATE_RECEIPT
    expected_source_digests = receipt["source_digests"]
    observed_source_digests = {}
    for relative in expected_source_digests:
        try:
            target = (root / relative).resolve(strict=True)
            target.relative_to(root)
            observed_digest = "sha256:" + sha256(target.read_bytes()).hexdigest()
        except (OSError, ValueError) as exc:
            raise ValueError(
                "PACKAGE_INSTANCE_APPLICABILITY_REVIEW_SOURCE_UNAVAILABLE:"
                + relative
            ) from exc
        observed_source_digests[relative] = observed_digest
    if observed_source_digests not in (
        _PACKAGE_REVIEW_PRIOR_DOCUMENTARY_COHORT_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_PRIOR_NO_LINK_DOCUMENTARY_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_PRIOR_RETAINED_FACET_DOCUMENTARY_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_PRIOR_PAGES_ONLY_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_PRIOR_PAGES_SCHEMA_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_PRIOR_FIXTURE_LEDGER_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_PRIOR_EXACT_SOURCE_DIGESTS,
        expected_source_digests, _PACKAGE_REVIEW_PRIOR_HARNESS_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_HISTORICAL_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_PRIOR_POLISH3_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_PRIOR_POLISH4_FOUNDATION_SOURCE_DIGESTS,
        _PACKAGE_REVIEW_PRIOR_CONTENT_COORDINATE_BASE_SOURCE_DIGESTS,
    ):
        changed = next(
            relative for relative, expected_digest in expected_source_digests.items()
            if observed_source_digests[relative] != expected_digest
        )
        raise ValueError("PACKAGE_INSTANCE_APPLICABILITY_REVIEW_SOURCE_DIFFERS:" + changed)
    selected_namespace_raw, namespace_document = _source_package_namespace_context(root)
    namespace_document, _ = package_manifest_migration._prepare_retained_harness_refresh(
        root, namespace_document
    )
    catalog_rows = package_semantic_ownership.catalog_document(
        root, namespace_document=namespace_document,
        qualify_current_harness_applicability=True,
    )["objects"]
    selected = [
        row for row in catalog_rows if row.get("object_id") == receipt["object_id"]
    ]
    if len(selected) != 1:
        raise ValueError("PACKAGE_INSTANCE_APPLICABILITY_REVIEW_COORDINATE_MISSING")
    row = selected[0]
    observed_coordinate_digest = (
        package_original_kind_catalog_runtime._source_coordinate_digest(
            row["object_id"],
            row["primary_kind"],
            tuple(row["owned_paths"]),
            row["representation_role"],
            row["necessity_reason"],
            row["consequence_boundary"],
            tuple(row["specializations"]),
            tuple(
                (item["kind"], item["status"], item["reason"])
                for item in row["root_role_decisions"]
            ),
            tuple(
                (item["name"], tuple(item["targets"]))
                for item in row["operands"]
            ),
        )
    )
    if observed_coordinate_digest != receipt["expected_source_coordinate_digest"]:
        raise ValueError(
            "PACKAGE_INSTANCE_APPLICABILITY_REVIEW_COORDINATE_DIFFERS"
        )

    result: dict[str, dict[str, Any]] = {}
    for module in package_manifest_migration._PACKAGE_REVIEW_MODULES:
        document = module.review_document()
        if type(document) is not dict:
            raise ValueError(
                "PACKAGE_INSTANCE_APPLICABILITY_REVIEW_DOCUMENT_INVALID:"
                + module.__name__
            )
        overlap = set(result).intersection(document)
        if overlap:
            raise ValueError(
                "PACKAGE_INSTANCE_APPLICABILITY_REVIEW_OVERLAP:"
                + min(overlap)
            )
        result.update(deepcopy(document))
    if not result:
        raise ValueError("PACKAGE_INSTANCE_APPLICABILITY_OBJECT_DENOMINATOR_EMPTY")
    closing_namespace_raw, _ = _source_package_namespace_context(
        root, closing_against=selected_namespace_raw,
    )
    if closing_namespace_raw != selected_namespace_raw:
        raise ValueError("PACKAGE_INSTANCE_APPLICABILITY_SELECTED_NAMESPACE_CHANGED")
    return result


def _declares_effect_domain(declarations: Any, marker: str) -> bool:
    """Recognize only a structured exact effect-domain token.

    Prose reasons frequently explain that a marker is absent. They are never
    positive consequence evidence. Only a declaration field explicitly named
    ``effect_domains`` (or a singular consequence-domain equivalent) can select
    a carrier, and the marker must be one complete token.
    """
    if not isinstance(declarations, Mapping):
        return False
    for declaration in declarations.values():
        if not isinstance(declaration, Mapping):
            continue
        for field in ("effect_domains", "effect_domain", "consequence_domain"):
            value = declaration.get(field)
            if type(value) is str and marker in (
                value.replace(",", " ")
                .replace(";", " ")
                .replace("|", " ")
                .split()
            ):
                return True
            if type(value) in {list, tuple, set, frozenset} and marker in value:
                return True
    return False


_PACKAGE_REVIEW_ROW_FIELDS = frozenset({
    "claim_boundary",
    "classification",
    "declarations",
    "owned_paths",
    "primary_kind",
})
_PACKAGE_REVIEW_DEPENDENCY_FIELDS = frozenset({
    "local_endpoint_paths",
    "reason",
    "target_evidence_paths",
    "targets",
})


def _review_row_is_valid(
    object_id: str,
    row: Any,
    *,
    expected_object_ids: frozenset[str],
    all_owned_paths: frozenset[str],
    duplicated_owned_paths: frozenset[str],
) -> bool:
    """Validate one exact review row before it can support either promotion.

    Review modules are source-owned inputs, not trusted exemptions. Unknown row
    fields, invented obligation coordinates, partial declarations, and malformed
    dependency edges therefore reopen UNKNOWN instead of contributing to an
    all-object CONDITION_NOT_MET result or inventing a consequence carrier.
    """
    if not isinstance(row, Mapping):
        return False
    fields = frozenset(row)
    if fields not in {
        _PACKAGE_REVIEW_ROW_FIELDS,
        _PACKAGE_REVIEW_ROW_FIELDS | {"dependency_operands"},
    }:
        return False

    registry = namespace_registry()
    review_kinds = frozenset(
        kind for kind, contract in registry.items() if contract.obligations
    )
    obligation_schema = {
        obligation.id: (kind, frozenset(obligation.declaration_fields))
        for kind in review_kinds
        for obligation in registry[kind].obligations
    }
    if (
        type(row.get("primary_kind")) is not str
        or row["primary_kind"] not in registry
        or type(row.get("claim_boundary")) is not str
        or not row["claim_boundary"].strip()
    ):
        return False

    owned_paths = row.get("owned_paths")
    if (
        type(owned_paths) is not list
        or not owned_paths
        or any(type(path) is not str or not path for path in owned_paths)
        or len(owned_paths) != len(set(owned_paths))
        or bool(set(owned_paths) & duplicated_owned_paths)
    ):
        return False

    classification = row.get("classification")
    if type(classification) is not dict or set(classification) != review_kinds:
        return False
    applies: set[str] = set()
    for selected_kind, decision in classification.items():
        if type(decision) is not dict or set(decision) != {
            "evidence_paths", "reason", "status"
        }:
            return False
        status = decision.get("status")
        reason = decision.get("reason")
        evidence_paths = decision.get("evidence_paths")
        if (
            status not in {"APPLIES", "DOES_NOT_APPLY", "UNRESOLVED"}
            or type(reason) is not str
            or not reason.strip()
            or type(evidence_paths) is not list
            or any(type(path) is not str or not path for path in evidence_paths)
            or len(evidence_paths) != len(set(evidence_paths))
            or not set(evidence_paths) <= set(owned_paths)
            or (status == "UNRESOLVED") != (not evidence_paths)
        ):
            return False
        if status == "APPLIES":
            applies.add(selected_kind)

    declarations = row.get("declarations")
    if type(declarations) is not dict:
        return False
    expected_declarations = {
        obligation.id
        for selected_kind in applies
        for obligation in registry[selected_kind].obligations
    }
    if set(declarations) != expected_declarations:
        return False
    for obligation_id, declaration in declarations.items():
        schema = obligation_schema.get(obligation_id)
        if (
            schema is None
            or schema[0] not in applies
            or type(declaration) is not dict
            or set(declaration) != schema[1]
            or any(
                type(value) is not str or not value.strip()
                for value in declaration.values()
            )
        ):
            return False

    dependencies = row.get("dependency_operands", {})
    if type(dependencies) is not dict:
        return False
    for relation, binding in dependencies.items():
        if (
            type(relation) is not str
            or not relation.strip()
            or type(binding) is not dict
            or set(binding) != _PACKAGE_REVIEW_DEPENDENCY_FIELDS
            or type(binding.get("reason")) is not str
            or not binding["reason"].strip()
        ):
            return False
        for key in ("local_endpoint_paths", "target_evidence_paths", "targets"):
            values = binding.get(key)
            if (
                type(values) is not list
                or not values
                or any(type(value) is not str or not value for value in values)
                or len(values) != len(set(values))
            ):
                return False
        if (
            not set(binding["local_endpoint_paths"]) <= set(owned_paths)
            or not set(binding["target_evidence_paths"]) <= all_owned_paths
            or not set(binding["targets"]) <= expected_object_ids
            or object_id in binding["targets"]
        ):
            return False
    return True


def _unknown_applicability(
    kind: str,
    *,
    reason: str,
    object_denominator: int,
    missing_object_ids: list[str] | None = None,
    extra_object_ids: list[str] | None = None,
) -> dict[str, Any]:
    body = {
        "kind": kind,
        "status": "UNKNOWN",
        "reason": reason,
        "effect_domain": _PACKAGE_INSTANCE_EFFECT_DOMAIN[kind],
        "object_denominator": object_denominator,
        "reviewed_object_count": 0,
        "applies_count": 0,
        "does_not_apply_count": 0,
        "unresolved_count": object_denominator,
        "invalid_count": 0,
        "carrier_count": 0,
        "carriers": [],
        "next_unresolved": None,
        "missing_object_ids": list(missing_object_ids or ()),
        "extra_object_ids": list(extra_object_ids or ()),
        "checker_or_specimen_execution_is_carrier_evidence": False,
        "source_binding_digest": None,
        "source_bound_refutation_count": 0,
    }
    return {**body, "evidence_digest": value_digest(body)}


def reconcile_package_instance_applicability(
    kind: str,
    rows: Mapping[str, Any],
    *,
    expected_object_ids: frozenset[str] | set[str] | tuple[str, ...],
    source_inventory: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Reconcile one consequence family over every exact package object.

    A family-wide refutation exists only when every expected object contains a
    source-specific, evidenced DOES_NOT_APPLY decision and no declaration names
    the family's real effect domain. Any unresolved or malformed cell keeps the
    result UNKNOWN. APPLIES or a structured real-effect declaration selects the
    carrier immediately and makes the family necessary. Passing checker or
    specimen fields are deliberately ignored.
    """
    if kind not in _PACKAGE_INSTANCE_FAMILY_OBLIGATIONS:
        raise ValueError("PACKAGE_INSTANCE_APPLICABILITY_KIND_INVALID:" + kind)
    expected = frozenset(expected_object_ids)
    if not expected or not isinstance(rows, Mapping):
        return _unknown_applicability(
            kind,
            reason="The exact package applicability review is absent or empty.",
            object_denominator=len(expected),
        )
    actual = frozenset(rows)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        return _unknown_applicability(
            kind,
            reason=(
                "The exact package object denominator differs; a missing or extra "
                "object cannot be treated as a family-wide refutation."
            ),
            object_denominator=len(expected),
            missing_object_ids=missing,
            extra_object_ids=extra,
        )

    owned_path_counts: dict[str, int] = {}
    for candidate_row in rows.values():
        paths = (
            candidate_row.get("owned_paths")
            if isinstance(candidate_row, Mapping) else None
        )
        if type(paths) is list:
            for path in paths:
                if type(path) is str:
                    owned_path_counts[path] = owned_path_counts.get(path, 0) + 1
    all_owned_paths = frozenset(owned_path_counts)
    duplicated_owned_paths = frozenset(
        path for path, count in owned_path_counts.items() if count != 1
    )

    counts = {"APPLIES": 0, "DOES_NOT_APPLY": 0, "UNRESOLVED": 0}
    invalid: list[str] = []
    unresolved: list[str] = []
    carriers: dict[str, str] = {}
    bound_paths: set[str] = set()
    decision_paths: dict[str, list[str]] = {}
    effect_paths: dict[str, list[str]] = {}
    marker = _PACKAGE_INSTANCE_EFFECT_DOMAIN[kind]
    for object_id in sorted(expected):
        row = rows.get(object_id)
        if not _review_row_is_valid(
            object_id,
            row,
            expected_object_ids=expected,
            all_owned_paths=all_owned_paths,
            duplicated_owned_paths=duplicated_owned_paths,
        ):
            invalid.append(object_id)
            continue
        owned_paths = row.get("owned_paths")
        classification = row.get("classification")
        decision = (
            classification.get(kind)
            if isinstance(classification, Mapping)
            else None
        )
        if (
            type(owned_paths) is not list
            or not owned_paths
            or any(type(path) is not str or not path for path in owned_paths)
            or len(owned_paths) != len(set(owned_paths))
            or not isinstance(decision, Mapping)
        ):
            invalid.append(object_id)
            continue
        status = decision.get("status")
        reason = decision.get("reason")
        evidence_paths = decision.get("evidence_paths")
        if (
            status not in counts
            or type(reason) is not str
            or not reason.strip()
            or type(evidence_paths) is not list
            or any(type(path) is not str for path in evidence_paths)
            or len(evidence_paths) != len(set(evidence_paths))
            or not set(evidence_paths) <= set(owned_paths)
            or (status != "UNRESOLVED" and not evidence_paths)
        ):
            invalid.append(object_id)
            continue
        decision_paths[object_id] = list(evidence_paths)
        counts[status] += 1
        if status == "APPLIES":
            carriers[object_id] = "SOURCE_CLASSIFICATION_APPLIES"
        elif status == "UNRESOLVED":
            unresolved.append(object_id)
        if _declares_effect_domain(row.get("declarations"), marker):
            effect_paths[object_id] = list(owned_paths)
            carriers[object_id] = "DECLARED_" + marker + "_EFFECT"

    def bind(paths: list[str]) -> bool:
        if not isinstance(source_inventory, Mapping):
            return False
        if any(
            type(source_inventory.get(path)) is not str
            or not source_inventory[path].startswith("sha256:")
            or len(source_inventory[path]) != 71
            or any(
                character not in "0123456789abcdef"
                for character in source_inventory[path][7:]
            )
            for path in paths
        ):
            return False
        bound_paths.update(paths)
        return True

    # Positive applicability always requires current source binding. A missing
    # binding cannot demote APPLIES to absence; it reopens UNKNOWN instead.
    for object_id in list(carriers):
        paths = (
            effect_paths[object_id]
            if object_id in effect_paths
            else decision_paths[object_id]
        )
        if not bind(paths):
            invalid.append(object_id)
            carriers.pop(object_id)

    source_bound_refutation_count = 0
    # Hashing every package path is required only at the all-DNE promotion
    # boundary. If a cell is already unresolved, the family stays UNKNOWN and
    # no graph-sized source scan is needed merely to rediscover that fact.
    if not carriers and not invalid and not unresolved:
        for object_id in sorted(expected):
            if bind(decision_paths[object_id]):
                source_bound_refutation_count += 1
            else:
                invalid.append(object_id)

    if carriers:
        status = "NECESSARY"
        reason = (
            "At least one exact source-owned package object applies this family or "
            "declares its real consequence domain; package obligations are necessary."
        )
    elif invalid or unresolved:
        status = "UNKNOWN"
        reason = (
            "A family-wide CONDITION_NOT_MET result requires every exact package "
            "object to have a validated DOES_NOT_APPLY decision and no contradictory "
            "real-effect declaration."
        )
    else:
        status = "SOURCE_BOUND_CONDITION_NOT_MET"
        reason = (
            "Every exact package object has a source-specific DOES_NOT_APPLY decision "
            "and no declaration names the family's real consequence domain."
        )
    carrier_rows = [
        {"object_id": object_id, "basis": basis}
        for object_id, basis in sorted(carriers.items())
    ]
    body = {
        "kind": kind,
        "status": status,
        "reason": reason,
        "effect_domain": marker,
        "object_denominator": len(expected),
        "reviewed_object_count": sum(counts.values()),
        "applies_count": counts["APPLIES"],
        "does_not_apply_count": counts["DOES_NOT_APPLY"],
        "unresolved_count": counts["UNRESOLVED"],
        "invalid_count": len(invalid),
        "carrier_count": len(carrier_rows),
        "carriers": carrier_rows,
        "next_unresolved": (
            invalid[0] if invalid else unresolved[0] if unresolved else None
        ),
        "missing_object_ids": [],
        "extra_object_ids": [],
        "checker_or_specimen_execution_is_carrier_evidence": False,
        "source_binding_digest": (
            value_digest({
                "files": [
                    {"path": path, "sha256": source_inventory[path]}
                    for path in sorted(bound_paths)
                ]
            })
            if isinstance(source_inventory, Mapping) else None
        ),
        "source_bound_refutation_count": source_bound_refutation_count,
    }
    return {**body, "evidence_digest": value_digest(body)}


def _package_instance_applicability_assessments() -> dict[str, dict[str, Any]]:
    """Compute all three families from one fresh exact review snapshot."""
    try:
        rows = _source_owned_package_review()
    except (ImportError, OSError, TypeError, ValueError) as exc:
        reason = (
            "The source-owned package applicability review could not be validated "
            "(" + type(exc).__name__ + "); no absence or exemption is inferred."
        )
        return {
            kind: _unknown_applicability(
                kind,
                reason=reason,
                object_denominator=0,
            )
            for kind in _PACKAGE_INSTANCE_FAMILY_OBLIGATIONS
        }
    expected = frozenset(rows)
    needs_source_binding = any(
        any(
            isinstance(row, Mapping)
            and (
                isinstance(row.get("classification"), Mapping)
                and isinstance(row["classification"].get(kind), Mapping)
                and row["classification"][kind].get("status") == "APPLIES"
                or _declares_effect_domain(
                    row.get("declarations"),
                    _PACKAGE_INSTANCE_EFFECT_DOMAIN[kind],
                )
            )
            for row in rows.values()
        )
        or all(
            isinstance(row, Mapping)
            and isinstance(row.get("classification"), Mapping)
            and isinstance(row["classification"].get(kind), Mapping)
            and row["classification"][kind].get("status") == "DOES_NOT_APPLY"
            for row in rows.values()
        )
        for kind in _PACKAGE_INSTANCE_FAMILY_OBLIGATIONS
    )
    source_inventory: Mapping[str, str] | None = None
    if needs_source_binding:
        try:
            root = Path(__file__).resolve().parents[3]
            opening = _package_review_source_snapshot(root, rows)
            closing = _package_review_source_snapshot(root, rows)
            if closing != opening:
                raise ValueError("PACKAGE_INSTANCE_APPLICABILITY_SOURCE_CHANGED")
            source_inventory = opening
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            reason = (
                "The source-owned carrier or full-refutation evidence could not "
                "be byte-bound (" + type(exc).__name__ + "); applicability remains "
                "UNKNOWN."
            )
            return {
                kind: _unknown_applicability(
                    kind,
                    reason=reason,
                    object_denominator=len(expected),
                )
                for kind in _PACKAGE_INSTANCE_FAMILY_OBLIGATIONS
            }
    return {
        kind: reconcile_package_instance_applicability(
            kind,
            rows,
            expected_object_ids=expected,
            source_inventory=source_inventory,
        )
        for kind in _PACKAGE_INSTANCE_FAMILY_OBLIGATIONS
    }


def package_instance_applicability_blocker(obligation_id: str) -> str | None:
    """Return a fresh source-bound UNKNOWN, never a static absence shortcut."""
    kind = obligation_id.split("-", 1)[0]
    if obligation_id not in _PACKAGE_INSTANCE_FAMILY_OBLIGATIONS.get(kind, ()):
        return None
    assessment = _package_instance_applicability_assessments()[kind]
    return assessment["reason"] if assessment["status"] == "UNKNOWN" else None


def accumulated_roles(registry: Mapping[str, Any], kind: str) -> tuple[str, ...]:
    """Return the exact additive role chain; inheritance never replaces a role."""
    roles: list[str] = []
    selected: str | None = kind
    while selected is not None:
        if selected in roles or selected not in registry:
            raise ValueError("PACKAGE_CONTRACT_MATRIX_ROLE_CHAIN_INVALID:" + kind)
        roles.append(selected)
        selected = registry[selected].extends
    return tuple(roles)


def _callable_mechanism(path: Any) -> bool:
    if type(path) is not str or not path.strip():
        return False
    return callable(_checking_mechanism_callable(path))


def _profile_coordinates(selected: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(
        [selected["source_routes"][str(tier)] for tier in (1, 2, 3)]
        + [coordinate for tier in (1, 2, 3)
           for coordinate in selected["behavioral_routes"][str(tier)]]
    )


def _route_type(route: Mapping[str, Any]) -> str:
    from verifier.runtime import (
        added_kind_behavioral_routes,
        package_execution,
        package_source_contracts,
    )

    selected = dict(route)
    if package_source_contracts.is_route(selected):
        return "SOURCE_ADAPTER"
    if package_execution.route_mechanism(selected) is not None:
        return "PACKAGE_EXECUTION_ADAPTER"
    if added_kind_behavioral_routes.is_route(selected):
        return "ADDED_KIND_BEHAVIORAL"
    return "NATIVE_RECHECKER"


def _matrix_route(route: Mapping[str, Any]) -> dict[str, Any]:
    try:
        applicability = validate_applicability_binding(dict(route))
    except (TypeError, ValueError):
        applicability = deepcopy(route.get("applicability", {}))
    mode = applicability.get("mode") if isinstance(applicability, Mapping) else None
    mechanism = route.get("checking_mechanism")
    route_type = _route_type(route)
    return {
        "coordinate": route.get("coordinate"),
        "obligation_id": route.get("obligation_id"),
        "tier": route.get("tier"),
        "reason": route.get("reason"),
        "exact_claim": route.get("exact_claim"),
        "semantic_version": route.get("semantic_version"),
        "proposition_digest": route.get("proposition_digest"),
        "mechanism_digest": route.get("mechanism_digest"),
        "certificate_schema_version": route.get("certificate_schema_version"),
        "checking_mechanism": mechanism,
        "mechanism_status": "CALLABLE" if _callable_mechanism(mechanism) else "UNKNOWN",
        "adapter": route.get("adapter"),
        "route_type": route_type,
        "applicability": deepcopy(applicability),
        "applicability_digest": route.get("applicability_digest"),
        "catalog_presence": "PRESENT_NOT_CONFORMANCE",
        "schema_presence": "PRESENT_NOT_CONFORMANCE",
        "package_graph_reachability": "REQUIRES_FRESH_INSTANCE",
        "package_instance_execution_status": "NOT_ASSESSED",
        "source_variant_refutation_reachability": (
            (
                "SOURCE_BOUND_CONDITION_NOT_MET_AVAILABLE_AFTER_FRESH_SOURCE_ADAPTATION"
                if mode == "CONDITIONAL" else
                "PROHIBITED_FOR_NECESSARY"
            )
            if route_type == "NATIVE_RECHECKER" else "REQUIRES_FRESH_INSTANCE"
        ),
        "native_specimen_is_instance_evidence": False,
        "refutation_route": (
            {
                "status": "SOURCE_BOUND_CONDITION_NOT_MET",
                "condition": applicability.get("condition"),
                "unknown_condition": applicability.get("unknown_condition"),
                "classification": "CONDITION_NOT_MET",
                "evidence_origin": "INSTALLED_SOURCE_VARIANT_APPLICABILITY_REVIEW",
                "claim_boundary": (
                    "A source-bound non-trigger refutes only this exact route; "
                    "it does not establish its obligation family."
                ),
            }
            if mode == "CONDITIONAL" else
            {
                "status": "PROHIBITED_FOR_NECESSARY",
                "condition": applicability.get("condition")
                    if isinstance(applicability, Mapping) else None,
                "claim_boundary": (
                    "A necessary route cannot be discharged by a negative or "
                    "optional disposition."
                ),
            }
        ),
    }


def _repository_admission_route(route: Mapping[str, Any]) -> dict[str, Any]:
    """Project a repository-global Tier-0 gate without recasting it as a kind."""
    try:
        applicability = validate_applicability_binding(dict(route))
    except (TypeError, ValueError):
        applicability = deepcopy(route.get("applicability", {}))
    mechanism = "verifier.runtime.tier_zero.assess_tier_zero"
    return {
        "coordinate": route.get("coordinate"),
        "obligation_id": route.get("obligation_id"),
        "tier": 0,
        "reason": route.get("rationale"),
        "exact_claim": route.get("exact_claim"),
        "required_evidence": deepcopy(route.get("required_evidence", [])),
        "checking_mechanism": mechanism,
        "mechanism_status": "CALLABLE" if _callable_mechanism(mechanism) else "UNKNOWN",
        "applicability": deepcopy(applicability),
        "applicability_digest": route.get("applicability_digest"),
        "catalog_presence": "PRESENT_NOT_CONFORMANCE",
        "schema_presence": "PRESENT_NOT_CONFORMANCE",
        "package_graph_reachability": "REQUIRES_FRESH_POLISH_0_REPOSITORY_ADMISSION",
        "native_specimen_is_instance_evidence": False,
        "refutation_route": {
            "status": "PROHIBITED_FOR_NECESSARY",
            "condition": applicability.get("condition")
                if isinstance(applicability, Mapping) else None,
            "claim_boundary": (
                "A necessary repository-admission gate cannot be discharged by "
                "a negative, optional, catalog-only, or specimen-only disposition."
            ),
        },
    }


def _matrix_body() -> dict[str, Any]:
    """Build the static denominator; this is not a package-conformance result."""
    from verifier.runtime.manifest_gate import _admission_catalog, obligation_catalog

    registry = namespace_registry()
    profile_document = document()
    profiles = profile_document["profiles"]
    repository_admission = [
        _repository_admission_route(row) for row in _admission_catalog()
    ]
    catalog = [deepcopy(row) for row in obligation_catalog() if row["tier"] <= 3]
    field_source_inventory = _declaration_field_source_inventory(catalog)
    field_evidence = {
        obligation.id: declaration_field_evidence(
            obligation.id,
            catalog=catalog,
            source_inventory=field_source_inventory,
        )
        for kind in _ADDED_ROUTES
        for obligation in registry[kind].obligations
    }
    mapping_evidence = {
        obligation_id: _semantic_mapping_evidence(
            obligation_id,
            catalog=catalog,
        )
        for obligation_id in sorted(_SEMANTIC_MAPPING_BINDINGS)
    }
    semantic_mapping_blockers: dict[str, str] = {}
    for obligation_id in sorted(
        set(_SEMANTIC_MAPPING_BLOCKERS)
        | set(mapping_evidence)
        | set(field_evidence)
    ):
        blocker = _compose_semantic_mapping_blocker(
            obligation_id,
            mapping_evidence.get(obligation_id),
            field_evidence.get(obligation_id),
        )
        if blocker is not None:
            semantic_mapping_blockers[obligation_id] = blocker
    package_applicability = _package_instance_applicability_assessments()
    catalog_coordinates = [row.get("coordinate") for row in catalog]
    by_coordinate = {
        row["coordinate"]: row
        for row in catalog
        if type(row.get("coordinate")) is str
    }
    required_coordinates = {
        coordinate
        for selected in profiles.values()
        for coordinate in _profile_coordinates(selected)
    }
    kinds: dict[str, dict[str, Any]] = {}
    for kind in sorted(set(registry) | set(profiles)):
        contract = registry.get(kind)
        selected = profiles.get(kind)
        if contract is None or selected is None:
            continue
        coordinates = _profile_coordinates(selected)
        source_coordinates = set(selected["source_routes"].values())
        covered: dict[str, dict[str, Any]] = {}
        for coordinate in sorted(source_coordinates):
            route = by_coordinate.get(coordinate, {})
            for obligation in route.get("covered_admission_obligations", []):
                if type(obligation) is dict and type(obligation.get("obligation_id")) is str:
                    covered.setdefault(obligation["obligation_id"], obligation)
        declared = {obligation.id: obligation for obligation in contract.obligations}
        profile_obligations = []
        for obligation_id, mapped in selected[
            "family_obligation_route_mapping"
        ].items():
            declaration = declared.get(obligation_id)
            source = covered.get(obligation_id, {})
            reason = declaration.reason if declaration is not None else source.get("reason")
            applicability = (
                deepcopy(declaration.applicability)
                if declaration is not None else
                deepcopy(by_coordinate.get(selected["source_routes"]["1"], {}).get(
                    "applicability", {}
                ))
            )
            semantic_evidence = mapping_evidence.get(obligation_id)
            declaration_evidence = field_evidence.get(obligation_id)
            semantic_blocker = semantic_mapping_blockers.get(obligation_id)
            applicability_assessment = package_applicability.get(kind)
            package_applicability_blocker = (
                applicability_assessment["reason"]
                if applicability_assessment is not None
                and applicability_assessment["status"] == "UNKNOWN"
                else None
            )
            profile_obligations.append({
                "obligation_id": obligation_id,
                "origin": (
                    "NAMESPACE_ADMISSION" if declaration is not None
                    else "SOURCE_ADAPTER"
                ),
                "reason": reason,
                "evidence_requirement": (
                    declaration.evidence_requirement if declaration is not None
                    else "Bind the exact installed review and current owned-source denominator."
                ),
                "declaration_fields": (
                    list(declaration.declaration_fields) if declaration is not None else []
                ),
                "applicability": applicability,
                "mapped_routes": list(mapped),
                # Added-kind declarations map one source route directly.  The
                # 26 retained profiles predate that mapping shape: their one
                # review-binding obligation maps the behavioral denominator,
                # while all three ``.90`` adapters carry its current-source
                # evidence.  Keep both representations explicit here rather
                # than treating absence from the old mapping as an exemption.
                "source_evidence_routes": (
                    [coordinate for coordinate in mapped
                     if coordinate in source_coordinates]
                    if declaration is not None else sorted(source_coordinates)
                ),
                "behavioral_routes": [
                    coordinate for coordinate in mapped
                    if coordinate not in source_coordinates
                ],
                "required_at_every_polish_tier": declaration is not None,
                "earliest_executable_tier": min(
                    _tier_from_coordinate(coordinate) for coordinate in mapped
                ),
                "semantic_mapping_status": (
                    "UNKNOWN" if semantic_blocker is not None
                    else (
                        "SOURCE_BOUND_EXECUTABLE_MAPPING_NOT_CONFORMANCE"
                        if semantic_evidence is not None else
                        "BOUNDED_ROUTE_DECLARED_NOT_CONFORMANCE"
                    )
                ),
                "semantic_mapping_blocker": semantic_blocker,
                "semantic_mapping_evidence": deepcopy(semantic_evidence),
                "declaration_field_evidence": deepcopy(declaration_evidence),
                "unmapped_declaration_fields": (
                    deepcopy(declaration_evidence[
                        "unmapped_declaration_fields"
                    ])
                    if declaration_evidence is not None else []
                ),
                "package_instance_applicability_status": (
                    {
                        "UNKNOWN": "UNKNOWN_SOURCE_BOUND_PACKAGE_APPLICABILITY",
                        "NECESSARY": "NECESSARY_SOURCE_BOUND_PACKAGE_CARRIER",
                        "SOURCE_BOUND_CONDITION_NOT_MET": (
                            "SOURCE_BOUND_CONDITION_NOT_MET"
                        ),
                    }[applicability_assessment["status"]]
                    if applicability_assessment is not None else
                    "REQUIRES_FRESH_INSTANCE_ASSESSMENT"
                ),
                "package_instance_applicability_blocker": (
                    package_applicability_blocker
                ),
                "package_instance_applicability_evidence": (
                    deepcopy(applicability_assessment)
                    if applicability_assessment is not None else None
                ),
                "package_graph_reachability": "REQUIRES_FRESH_INSTANCE",
            })
        kinds[kind] = {
            "kind": kind,
            "extends": contract.extends,
            "reason": contract.reason,
            "accumulated_roles": list(accumulated_roles(registry, kind)),
            "namespace_admission_obligations": [
                {
                    "obligation_id": obligation.id,
                    "reason": obligation.reason,
                    "evidence_requirement": obligation.evidence_requirement,
                    "declaration_fields": list(obligation.declaration_fields),
                    "applicability": deepcopy(obligation.applicability),
                    "applicability_digest": obligation.applicability_digest,
                }
                for obligation in contract.obligations
            ],
            "profile_obligations": profile_obligations,
            "source_evidence_routes": sorted(source_coordinates),
            "routes": [
                _matrix_route(by_coordinate[coordinate])
                for coordinate in coordinates
                if coordinate in by_coordinate
            ],
        }
    return {
        "schema_version": MATRIX_SCHEMA,
        "through_tier": 3,
        "kind_denominators": deepcopy(profile_document["kind_denominators"]),
        "repository_admission_obligation_denominator": len(repository_admission),
        "kind_denominator": len(kinds),
        "namespace_admission_obligation_denominator": sum(
            len(row["namespace_admission_obligations"]) for row in kinds.values()
        ),
        "profile_obligation_denominator": sum(
            len(row["profile_obligations"]) for row in kinds.values()
        ),
        "family_obligation_denominator": (
            len(repository_admission)
            + sum(len(row["profile_obligations"]) for row in kinds.values())
        ),
        "defined_obligation_denominator": len({
            *(
                row["obligation_id"]
                for row in repository_admission
            ),
            *(
                obligation["obligation_id"]
                for row in kinds.values()
                for obligation in row["profile_obligations"]
            ),
            *(
                route["obligation_id"]
                for row in kinds.values()
                for route in row["routes"]
            ),
        }),
        "route_denominator": sum(len(row["routes"]) for row in kinds.values()),
        "base_core_route_denominator": sum(
            len(kinds[kind]["routes"]) for kind in _EXPECTED_BASE_CORE_KINDS
        ),
        "package_added_route_denominator": sum(
            len(kinds[kind]["routes"])
            for kind in _EXPECTED_PACKAGE_ADDED_KINDS
        ),
        "catalog_route_denominator": len(catalog),
        "catalog_duplicate_coordinates": sorted(
            coordinate for coordinate in set(catalog_coordinates)
            if catalog_coordinates.count(coordinate) != 1
        ),
        "profile_routes_missing_catalog": sorted(
            required_coordinates - set(by_coordinate)
        ),
        "unprofiled_catalog_routes": sorted(
            set(by_coordinate) - required_coordinates
        ),
        "repository_admission_obligations": repository_admission,
        "kinds": kinds,
        "semantic_mapping_status": (
            "UNKNOWN" if semantic_mapping_blockers else "BOUNDED"
        ),
        "semantic_mapping_blockers": [
            {"obligation_id": obligation_id, "status": "UNKNOWN", "reason": reason}
            for obligation_id, reason in sorted(semantic_mapping_blockers.items())
        ],
        "package_instance_applicability_status": (
            "UNKNOWN"
            if any(
                row["status"] == "UNKNOWN"
                for row in package_applicability.values()
            )
            else "NECESSARY"
            if any(
                row["status"] == "NECESSARY"
                for row in package_applicability.values()
            )
            else "SOURCE_BOUND_CONDITION_NOT_MET"
        ),
        "package_instance_applicability_assessments": deepcopy(
            package_applicability
        ),
        "package_instance_applicability_blockers": [
            {
                "obligation_id": obligation_id,
                "status": "UNKNOWN",
                "reason": package_applicability[kind]["reason"],
            }
            for kind, obligation_ids in _PACKAGE_INSTANCE_FAMILY_OBLIGATIONS.items()
            if package_applicability[kind]["status"] == "UNKNOWN"
            for obligation_id in obligation_ids
        ],
        "production_preflight_status": "BOUNDED_ROUTE_BINDING_AVAILABLE",
        "production_preflight_blockers": [],
        "production_preflight_route_summary": {
            "native_route_count": 113,
            "conditional_source_refutation_available": 112,
            "necessary_source_refutation_prohibited": 1,
            "necessary_coordinate": "OBJECT-1.1",
            "claim_boundary": (
                "The enclosing production family cell supplies kind and tier, then "
                "the source adapter binds that coordinate to exactly one installed "
                "route. Conditional routes may be refuted only after fresh source "
                "adaptation PASS; OBJECT-1.1 remains necessary and non-refutable."
            ),
        },
        "claim_boundary": (
            "This matrix establishes the exact installed denominator and names each "
            "reason, applicability disposition, callable mechanism, and required "
            "fresh-execution path. It does not establish that a mapped mechanism "
            "covers every declaration-family semantic; those audited gaps remain "
            "UNKNOWN. Semantic mapping quality and current-package applicability "
            "are reported separately. Catalog, schema, adapter, or specimen presence is not "
            "conformance; only fresh package-graph instances can close a route."
        ),
    }


def _matrix_finding(
    code: str,
    kind: str | None,
    reason: str,
    *,
    obligation_id: str | None = None,
    coordinate: str | None = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "status": "FAIL",
        "kind": kind,
        "obligation_id": obligation_id,
        "coordinate": coordinate,
        "reason": reason,
        "next_action": ["vstd", "polish", "3"],
    }


def audit_contract_coverage_matrix(
    candidate: Mapping[str, Any],
    *,
    _expected: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Audit a candidate matrix against independent current namespace/routes."""
    expected = deepcopy(_matrix_body() if _expected is None else _expected)
    selected = deepcopy(dict(candidate)) if isinstance(candidate, Mapping) else {}
    findings: list[dict[str, Any]] = []

    def add(code: str, kind: str | None, reason: str, **focus: Any) -> None:
        findings.append(_matrix_finding(code, kind, reason, **focus))

    candidate_kinds = selected.get("kinds")
    if type(candidate_kinds) is not dict:
        candidate_kinds = {}
        add(
            "PACKAGE_CONTRACT_MATRIX_KINDS_INVALID",
            None,
            "The matrix kinds field is absent or not an object.",
        )
    expected_kinds = set(_EXPECTED_NAMESPACE_KINDS)
    if selected.get("kind_denominators") != expected["kind_denominators"]:
        add(
            "PACKAGE_CONTRACT_MATRIX_KIND_PARTITION_DIFFERS",
            None,
            "The exact 26-kind retained-wire and 12-kind package-addition partition differs from the complete 38-kind package namespace.",
        )
    for kind in sorted(expected_kinds - set(candidate_kinds)):
        add(
            "PACKAGE_CONTRACT_MATRIX_KIND_MISSING",
            kind,
            "The exact installed 38-kind denominator omits this kind.",
        )
    for kind in sorted(set(candidate_kinds) - expected_kinds):
        add(
            "PACKAGE_CONTRACT_MATRIX_KIND_UNEXPECTED",
            kind,
            "A matrix row is outside the installed 38-kind denominator.",
        )

    for field, value in (
        (
            "repository_admission_obligation_denominator",
            MATRIX_REPOSITORY_ADMISSION_DENOMINATOR,
        ),
        ("kind_denominator", MATRIX_KIND_DENOMINATOR),
        (
            "base_core_route_denominator",
            MATRIX_BASE_CORE_ROUTE_DENOMINATOR,
        ),
        (
            "package_added_route_denominator",
            MATRIX_PACKAGE_ADDED_ROUTE_DENOMINATOR,
        ),
        (
            "namespace_admission_obligation_denominator",
            MATRIX_ADMISSION_OBLIGATION_DENOMINATOR,
        ),
        ("profile_obligation_denominator", MATRIX_PROFILE_OBLIGATION_DENOMINATOR),
        ("family_obligation_denominator", MATRIX_FAMILY_OBLIGATION_DENOMINATOR),
        ("defined_obligation_denominator", MATRIX_DEFINED_OBLIGATION_DENOMINATOR),
        ("route_denominator", MATRIX_ROUTE_DENOMINATOR),
        ("catalog_route_denominator", MATRIX_ROUTE_DENOMINATOR),
    ):
        if selected.get(field) != value:
            add(
                "PACKAGE_CONTRACT_MATRIX_DENOMINATOR_DIFFERS",
                None,
                field + " must equal " + str(value) + ".",
            )
    for field in (
        "catalog_duplicate_coordinates",
        "profile_routes_missing_catalog",
        "unprofiled_catalog_routes",
    ):
        if selected.get(field) != []:
            add(
                "PACKAGE_CONTRACT_MATRIX_CATALOG_PROFILE_DIFFERS",
                None,
                field + " must be empty; catalog presence cannot widen profiles.",
            )

    repository_rows = selected.get("repository_admission_obligations")
    repository_by_coordinate = {
        item.get("coordinate"): item
        for item in repository_rows if type(item) is dict
    } if type(repository_rows) is list else {}
    expected_repository_rows = {
        item["coordinate"]: item
        for item in expected["repository_admission_obligations"]
    }
    expected_repository_coordinates = set(
        _EXPECTED_REPOSITORY_ADMISSION_COORDINATES
    )
    for coordinate in sorted(
        expected_repository_coordinates - set(repository_by_coordinate)
    ):
        expected_route = expected_repository_rows.get(coordinate, {})
        add(
            "PACKAGE_CONTRACT_MATRIX_REPOSITORY_ADMISSION_MISSING",
            None,
            "A repository-global Tier-0 obligation is absent from the matrix.",
            obligation_id=expected_route.get("obligation_id"),
            coordinate=coordinate,
        )
    for coordinate in sorted(
        set(repository_by_coordinate) - expected_repository_coordinates
    ):
        route = repository_by_coordinate[coordinate]
        add(
            "PACKAGE_CONTRACT_MATRIX_REPOSITORY_ADMISSION_UNEXPECTED",
            None,
            "A repository-admission row is outside the exact nine-gate denominator.",
            obligation_id=route.get("obligation_id"),
            coordinate=coordinate,
        )
    for coordinate in sorted(
        expected_repository_coordinates & set(repository_by_coordinate)
    ):
        route = repository_by_coordinate[coordinate]
        expected_route = expected_repository_rows.get(coordinate)
        obligation_id = route.get("obligation_id")
        if type(route.get("reason")) is not str or not route["reason"].strip():
            add(
                "PACKAGE_CONTRACT_MATRIX_REASON_MISSING",
                None,
                "Every repository-admission obligation requires its exact reason.",
                obligation_id=obligation_id,
                coordinate=coordinate,
            )
        if not _callable_mechanism(route.get("checking_mechanism")):
            add(
                "PACKAGE_CONTRACT_MATRIX_MECHANISM_MISSING",
                None,
                "The repository-admission obligation lacks its executable mechanism.",
                obligation_id=obligation_id,
                coordinate=coordinate,
            )
        applicability = route.get("applicability")
        if (
            type(applicability) is not dict
            or applicability.get("mode") != "NECESSARY"
            or type(applicability.get("reason")) is not str
            or not applicability["reason"].strip()
            or applicability.get("unknown_condition") != "NOT_EXEMPT"
        ):
            add(
                "PACKAGE_CONTRACT_MATRIX_APPLICABILITY_INVALID",
                None,
                "Repository admission is necessary; UNKNOWN is not exemption.",
                obligation_id=obligation_id,
                coordinate=coordinate,
            )
        if route != expected_route:
            add(
                "PACKAGE_CONTRACT_MATRIX_REPOSITORY_ADMISSION_DIFFERS",
                None,
                "The repository-admission reason, evidence, mechanism or boundary differs.",
                obligation_id=obligation_id,
                coordinate=coordinate,
            )

    selected_blockers = {
        item.get("obligation_id"): item
        for item in selected.get("semantic_mapping_blockers", [])
        if type(item) is dict
    } if type(selected.get("semantic_mapping_blockers")) is list else {}
    expected_blockers = {
        item["obligation_id"]: item
        for item in expected["semantic_mapping_blockers"]
    }
    for obligation_id in sorted(set(expected_blockers) - set(selected_blockers)):
        add(
            "PACKAGE_CONTRACT_MATRIX_SEMANTIC_MAPPING_MISSING",
            obligation_id.split("-", 1)[0],
            "The explicit source-audited UNKNOWN semantic-mapping blocker is absent.",
            obligation_id=obligation_id,
        )
    for obligation_id in sorted(set(selected_blockers) - set(expected_blockers)):
        add(
            "PACKAGE_CONTRACT_MATRIX_SEMANTIC_MAPPING_UNEXPECTED",
            obligation_id.split("-", 1)[0],
            "A semantic-mapping blocker is outside the current source audit.",
            obligation_id=obligation_id,
        )
    for obligation_id in sorted(set(expected_blockers) & set(selected_blockers)):
        if selected_blockers[obligation_id] != expected_blockers[obligation_id]:
            add(
                "PACKAGE_CONTRACT_MATRIX_SEMANTIC_MAPPING_DIFFERS",
                obligation_id.split("-", 1)[0],
                "The source-audited UNKNOWN semantic-mapping reason differs.",
                obligation_id=obligation_id,
            )
    if selected.get("semantic_mapping_status") != expected[
        "semantic_mapping_status"
    ]:
        add(
            "PACKAGE_CONTRACT_MATRIX_SEMANTIC_MAPPING_STATUS_DIFFERS",
            None,
            "Known semantic-mapping UNKNOWNs cannot be promoted or omitted.",
        )
    selected_applicability_blockers = {
        item.get("obligation_id"): item
        for item in selected.get("package_instance_applicability_blockers", [])
        if type(item) is dict
    } if type(selected.get("package_instance_applicability_blockers")) is list else {}
    expected_applicability_blockers = {
        item["obligation_id"]: item
        for item in expected["package_instance_applicability_blockers"]
    }
    if (
        selected.get("package_instance_applicability_status")
            != expected["package_instance_applicability_status"]
        or selected.get("package_instance_applicability_assessments")
            != expected["package_instance_applicability_assessments"]
        or selected_applicability_blockers != expected_applicability_blockers
    ):
        add(
            "PACKAGE_CONTRACT_MATRIX_INSTANCE_APPLICABILITY_DIFFERS",
            None,
            "Current-package carrier UNKNOWNs cannot be omitted, promoted, or recast as semantic-mapping gaps.",
        )
    if (
        selected.get("production_preflight_status")
            != expected["production_preflight_status"]
        or selected.get("production_preflight_blockers")
            != expected["production_preflight_blockers"]
        or selected.get("production_preflight_route_summary")
            != expected["production_preflight_route_summary"]
    ):
        add(
            "PACKAGE_CONTRACT_MATRIX_PRODUCTION_PREFLIGHT_DIFFERS",
            None,
            "The source-audited original-kind production binding, counts, or blocker state differs.",
        )

    expected_rows = expected["kinds"]
    all_obligations: set[str] = set()
    all_route_obligations: set[str] = set()
    all_coordinates: set[str] = set()
    for kind in sorted(expected_kinds & set(candidate_kinds)):
        row = candidate_kinds[kind]
        expected_row = expected_rows.get(kind)
        if type(row) is not dict or expected_row is None:
            add(
                "PACKAGE_CONTRACT_MATRIX_KIND_INVALID",
                kind,
                "The kind row is not a current installed contract row.",
            )
            continue
        if type(row.get("reason")) is not str or not row["reason"].strip():
            add(
                "PACKAGE_CONTRACT_MATRIX_REASON_MISSING",
                kind,
                "Every kind requires its installed necessity reason.",
            )
        if row.get("accumulated_roles") != expected_row["accumulated_roles"]:
            add(
                "PACKAGE_CONTRACT_MATRIX_ACCUMULATED_ROLE_DIFFERS",
                kind,
                "The additive base-role chain differs; a specialization cannot erase its ancestors.",
            )
        for field in ("kind", "extends", "source_evidence_routes"):
            if row.get(field) != expected_row[field]:
                add(
                    "PACKAGE_CONTRACT_MATRIX_KIND_CONTRACT_DIFFERS",
                    kind,
                    field + " differs from the current namespace/profile contract.",
                )

        namespace_obligations = row.get("namespace_admission_obligations")
        namespace_by_id = {
            item.get("obligation_id"): item
            for item in namespace_obligations if type(item) is dict
        } if type(namespace_obligations) is list else {}
        expected_namespace = {
            item["obligation_id"]: item
            for item in expected_row["namespace_admission_obligations"]
        }
        for obligation_id in sorted(set(expected_namespace) - set(namespace_by_id)):
            add(
                "PACKAGE_CONTRACT_MATRIX_NAMESPACE_OBLIGATION_MISSING",
                kind,
                "A namespace-admission obligation is absent from its kind row.",
                obligation_id=obligation_id,
            )
        for obligation_id in sorted(set(namespace_by_id) - set(expected_namespace)):
            add(
                "PACKAGE_CONTRACT_MATRIX_NAMESPACE_OBLIGATION_UNEXPECTED",
                kind,
                "A namespace-admission obligation is outside the kind contract.",
                obligation_id=obligation_id,
            )
        for obligation_id in sorted(set(expected_namespace) & set(namespace_by_id)):
            if namespace_by_id[obligation_id] != expected_namespace[obligation_id]:
                add(
                    "PACKAGE_CONTRACT_MATRIX_NAMESPACE_OBLIGATION_DIFFERS",
                    kind,
                    "The namespace obligation reason, applicability, or evidence differs.",
                    obligation_id=obligation_id,
                )

        obligations = row.get("profile_obligations")
        obligation_rows = {
            item.get("obligation_id"): item
            for item in obligations if type(item) is dict
        } if type(obligations) is list else {}
        expected_obligations = {
            item["obligation_id"]: item
            for item in expected_row["profile_obligations"]
        }
        for obligation_id in sorted(set(expected_obligations) - set(obligation_rows)):
            add(
                "PACKAGE_CONTRACT_MATRIX_OBLIGATION_MISSING",
                kind,
                "A defined Tier-0/profile obligation is absent from the matrix.",
                obligation_id=obligation_id,
            )
        for obligation_id in sorted(set(obligation_rows) - set(expected_obligations)):
            add(
                "PACKAGE_CONTRACT_MATRIX_OBLIGATION_UNEXPECTED",
                kind,
                "An obligation is not present in the installed contract/profile.",
                obligation_id=obligation_id,
            )
        for obligation_id in sorted(set(expected_obligations) & set(obligation_rows)):
            obligation = obligation_rows[obligation_id]
            all_obligations.add(obligation_id)
            if type(obligation.get("reason")) is not str or not obligation["reason"].strip():
                add(
                    "PACKAGE_CONTRACT_MATRIX_REASON_MISSING",
                    kind,
                    "Every obligation requires its exact reason.",
                    obligation_id=obligation_id,
                )
            if not obligation.get("source_evidence_routes"):
                add(
                    "PACKAGE_CONTRACT_MATRIX_EVIDENCE_ROUTE_MISSING",
                    kind,
                    "The obligation has no exact source-evidence route.",
                    obligation_id=obligation_id,
                )
            applicability = obligation.get("applicability")
            if (
                type(applicability) is not dict
                or applicability.get("mode") not in {"NECESSARY", "CONDITIONAL"}
                or type(applicability.get("reason")) is not str
                or not applicability["reason"].strip()
                or applicability.get("unknown_condition") != "NOT_EXEMPT"
            ):
                add(
                    "PACKAGE_CONTRACT_MATRIX_APPLICABILITY_INVALID",
                    kind,
                    "Obligation applicability must be necessary or conditional-with-reason; UNKNOWN is not exemption.",
                    obligation_id=obligation_id,
                )
            if obligation != expected_obligations[obligation_id]:
                add(
                    "PACKAGE_CONTRACT_MATRIX_OBLIGATION_DIFFERS",
                    kind,
                    "The obligation reason, applicability or mapped route set differs.",
                    obligation_id=obligation_id,
                )

        routes = row.get("routes")
        route_rows = {
            item.get("coordinate"): item
            for item in routes if type(item) is dict
        } if type(routes) is list else {}
        expected_routes = {
            item["coordinate"]: item for item in expected_row["routes"]
        }
        for coordinate in sorted(set(expected_routes) - set(route_rows)):
            expected_route = expected_routes[coordinate]
            add(
                "PACKAGE_CONTRACT_MATRIX_ROUTE_MISSING",
                kind,
                "A profile-required Tier 1-3 route is absent.",
                obligation_id=expected_route["obligation_id"],
                coordinate=coordinate,
            )
        for coordinate in sorted(set(route_rows) - set(expected_routes)):
            route = route_rows[coordinate]
            add(
                "PACKAGE_CONTRACT_MATRIX_SYNTHETIC_ONLY_ROUTE",
                kind,
                "Catalog/schema/specimen-shaped presence is outside the package profile and is not reachable conformance.",
                obligation_id=route.get("obligation_id"),
                coordinate=coordinate,
            )
        for coordinate in sorted(set(expected_routes) & set(route_rows)):
            route = route_rows[coordinate]
            expected_route = expected_routes[coordinate]
            all_coordinates.add(coordinate)
            obligation_id = route.get("obligation_id")
            if type(obligation_id) is str:
                all_route_obligations.add(obligation_id)
            if type(route.get("reason")) is not str or not route["reason"].strip():
                add(
                    "PACKAGE_CONTRACT_MATRIX_REASON_MISSING",
                    kind,
                    "Every numbered route requires its exact reason.",
                    obligation_id=obligation_id,
                    coordinate=coordinate,
                )
            mechanism = route.get("checking_mechanism")
            if not _callable_mechanism(mechanism):
                add(
                    "PACKAGE_CONTRACT_MATRIX_MECHANISM_MISSING",
                    kind,
                    "The route lacks a resolvable executable mechanism or adapter.",
                    obligation_id=obligation_id,
                    coordinate=coordinate,
                )
            applicability = route.get("applicability")
            if (
                type(applicability) is not dict
                or applicability.get("mode") not in {"NECESSARY", "CONDITIONAL"}
                or type(applicability.get("reason")) is not str
                or not applicability["reason"].strip()
                or type(applicability.get("condition")) is not str
                or not applicability["condition"].strip()
                or applicability.get("unknown_condition") != "NOT_EXEMPT"
            ):
                add(
                    "PACKAGE_CONTRACT_MATRIX_APPLICABILITY_INVALID",
                    kind,
                    "Applicability must be necessary or conditional-with-reason; optional and unknown exemption are forbidden.",
                    obligation_id=obligation_id,
                    coordinate=coordinate,
                )
            if route.get("native_specimen_is_instance_evidence") is not False:
                add(
                    "PACKAGE_CONTRACT_MATRIX_SPECIMEN_BYPASS",
                    kind,
                    "A passing specimen is not package-graph instance evidence.",
                    obligation_id=obligation_id,
                    coordinate=coordinate,
                )
            if (
                route.get("package_instance_execution_status") != "NOT_ASSESSED"
                or route.get("package_graph_reachability")
                    != "REQUIRES_FRESH_INSTANCE"
            ):
                add(
                    "PACKAGE_CONTRACT_MATRIX_INSTANCE_EXECUTION_OVERCLAIMED",
                    kind,
                    "The static matrix cannot report an unexecuted package route as reached or closed.",
                    obligation_id=obligation_id,
                    coordinate=coordinate,
                )
            if route != expected_route:
                add(
                    "PACKAGE_CONTRACT_MATRIX_ROUTE_DIFFERS",
                    kind,
                    "The route differs from its current catalog/profile/mechanism binding.",
                    obligation_id=obligation_id,
                    coordinate=coordinate,
                )

    if len(all_obligations) != MATRIX_PROFILE_OBLIGATION_DENOMINATOR:
        add(
            "PACKAGE_CONTRACT_MATRIX_OBLIGATION_DENOMINATOR_DIFFERS",
            None,
            "The exact 62 profile-obligation identifiers are not unique and complete.",
        )
    if len(all_coordinates) != MATRIX_ROUTE_DENOMINATOR:
        add(
            "PACKAGE_CONTRACT_MATRIX_ROUTE_DENOMINATOR_DIFFERS",
            None,
            f"The exact {MATRIX_ROUTE_DENOMINATOR} Tier 1-3 coordinates are not unique and complete.",
        )
    if len(all_route_obligations) != MATRIX_ROUTE_DENOMINATOR:
        add(
            "PACKAGE_CONTRACT_MATRIX_ROUTE_OBLIGATION_DENOMINATOR_DIFFERS",
            None,
            f"The exact {MATRIX_ROUTE_DENOMINATOR} numbered route-obligation identifiers are not unique and complete.",
        )
    repository_obligation_ids = {
        row.get("obligation_id") for row in repository_by_coordinate.values()
        if type(row.get("obligation_id")) is str
    }
    if len(repository_obligation_ids | all_obligations | all_route_obligations) \
            != MATRIX_DEFINED_OBLIGATION_DENOMINATOR:
        add(
            "PACKAGE_CONTRACT_MATRIX_DEFINED_OBLIGATION_DENOMINATOR_DIFFERS",
            None,
            f"The exact {MATRIX_DEFINED_OBLIGATION_DENOMINATOR} repository, family, and numbered route obligations are not unique and complete.",
        )
    incoming_digest = selected.get("matrix_digest")
    incoming_body = {
        key: value for key, value in selected.items() if key != "matrix_digest"
    }
    if incoming_digest != value_digest(incoming_body):
        add(
            "PACKAGE_CONTRACT_MATRIX_DIGEST_DIFFERS",
            None,
            "The candidate matrix digest does not bind its current content.",
        )

    result_status = (
        "FAIL"
        if findings else
        "UNKNOWN"
        if (
            selected.get("package_instance_applicability_status") == "UNKNOWN"
            or selected.get("semantic_mapping_status") == "UNKNOWN"
        ) else
        "PASS"
    )
    result = {
        **selected,
        # Structural completeness cannot turn unresolved current-package
        # consequence applicability into PASS. The matrix remains inspectable
        # and finding-free, but package coverage must carry this UNKNOWN into
        # the verifier-bound cumulative denominator.
        "status": result_status,
        "findings": findings,
    }
    result.pop("matrix_digest", None)
    return {**result, "matrix_digest": value_digest(result)}


def contract_coverage_matrix() -> dict[str, Any]:
    """Return the audited installed 38-kind Tier 0-3 matrix."""
    body = _matrix_body()
    candidate = {
        **body,
        "status": (
            "UNKNOWN"
            if (
                body["package_instance_applicability_status"] == "UNKNOWN"
                or body["semantic_mapping_status"] == "UNKNOWN"
            )
            else "PASS"
        ),
        "findings": [],
    }
    candidate["matrix_digest"] = value_digest(candidate)
    return audit_contract_coverage_matrix(candidate, _expected=body)


__all__ = [
    "BASE_CORE_KIND_COUNT",
    "MATRIX_ADMISSION_OBLIGATION_DENOMINATOR",
    "MATRIX_BASE_CORE_ROUTE_DENOMINATOR",
    "MATRIX_DEFINED_OBLIGATION_DENOMINATOR",
    "MATRIX_FAMILY_OBLIGATION_DENOMINATOR",
    "MATRIX_KIND_DENOMINATOR",
    "MATRIX_PROFILE_OBLIGATION_DENOMINATOR",
    "MATRIX_PACKAGE_ADDED_ROUTE_DENOMINATOR",
    "MATRIX_REPOSITORY_ADMISSION_DENOMINATOR",
    "MATRIX_ROUTE_DENOMINATOR",
    "MATRIX_SCHEMA",
    "PACKAGE_ADDED_KIND_COUNT",
    "PACKAGE_KIND_COUNT",
    "SCHEMA",
    "VERSION",
    "accumulated_roles",
    "audit_contract_coverage_matrix",
    "contract_coverage_matrix",
    "document",
    "package_instance_applicability_blocker",
    "profile",
    "reconcile_package_instance_applicability",
    "required_coordinates",
    "semantic_mapping_blocker",
    "tier_four_source_route",
]
