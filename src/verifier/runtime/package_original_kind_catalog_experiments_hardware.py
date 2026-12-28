"""Original-kind audit for experiments and hardware-interop ownership rows.

Terminology: command-line interface (CLI); conjunctive normal form (CNF);
Compute Unified Device Architecture (CUDA); directed acyclic graph (DAG);
graphics processing unit (GPU); hash-based message authentication code (HMAC);
Hypertext Transfer Protocol (HTTP); identifier (ID); machine learning (ML); random number
generator (RNG); Boolean satisfiability problem (SAT); unsatisfiable (UNSAT);
uniform resource locator (URL); Coordinated Universal Time (UTC).

This catalog covers exactly the imported experiments and hardware-interop
semantic-ownership partitions. Every object lists all 25 original non-OBJECT
questions literally. Explicit root-role decisions are preserved cumulatively,
including their object-specific exclusion reasons. No omitted role, primary
absence, filename, path, complement, or OBJECT label creates a decision.
Unestablished questions remain UNRESOLVED.

The sealed profile is partial. It proves neither full-package closure,
experiment validity, physical truth, polish conformance, release, nor
deployment. JavaScript Object Notation (JSON); Verifier Standard (VSTD).

BEHAVIOR_OVERLAY adds decisions only for source UNRESOLVED cells. Each
overlay object is digest-bound to the working-tree bytes of its evidence
set (owned paths, declared helpers, and one hop of local imports). APPLIES
needs a cited line carrying a kind token. DOES_NOT_APPLY is retained only
with a positive source-owned identity basis and a mechanism-level closure
for that kind; zero keyword hits support it but never establish it. A claim
that fails a mechanical gate over the transitive local import closure
(keyword or synonym hits, process launches, callable-parameter invocations,
binary bytes, stale source) is downgraded to UNRESOLVED, with its exact
blocker recorded in `blocked`. The sealed profile and CLAIM_BOUNDARY are
unchanged, so the aggregate catalog closure is not affected by the overlay.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping

from verifier.runtime.package_original_kind_profiles import (
    APPLIES,
    DOES_NOT_APPLY,
    ORIGINAL_NON_OBJECT_KINDS,
    OriginalKindAssignment,
    OriginalKindDecision,
    owned_path_set_digest,
    seal_profile,
)
from verifier.runtime.package_semantic_ownership_model import SemanticOwnershipSpec

UNRESOLVED = "UNRESOLVED"
CLAIM_BOUNDARY = (
    "Exact current-source original-kind review for the experiments and "
    "hardware-interop ownership partitions. Every exclusion retains its "
    "feature-near source reason; all other unestablished questions remain "
    "UNRESOLVED. This partial profile establishes no package closure."
)


@dataclass(frozen=True)
class ExperimentsHardwareOriginalKindQuestion:
    """One literal source decision or explicit unresolved audit item."""

    kind: str
    status: str
    reason: str


@dataclass(frozen=True)
class ExperimentsHardwareOriginalKindAudit:
    """One exact source coordinate and all 25 original-kind questions."""

    group: str
    object_id: str
    expected_primary: str
    expected_owned_paths: tuple[str, ...]
    expected_owned_path_set_digest: str
    expected_representation_role: str
    expected_necessity_reason: str
    expected_consequence_boundary: str
    expected_specializations: tuple[str, ...]
    expected_root_role_decisions: tuple[tuple[str, str, str], ...]
    expected_source_coordinate_digest: str
    scope_reason: str
    questions: tuple[ExperimentsHardwareOriginalKindQuestion, ...]


_KIND_CRITERIA = {
    "ACTOR": "an accountable decision maker with its own control, instrument, decision-class, delegation, and attribution boundary",
    "AGENT": "an autonomous trajectory whose decisions and claims are bounded by one governing harness",
    "ARCH": "a computational architecture with layer, dependency, and tensor-shape semantics",
    "BENCH": "a finite evaluation benchmark with problems, oracles, scoring, coverage, and budgets",
    "BOT": "one situated closed loop binding an agent, simulation, observations, actions, and execution envelopes",
    "COLLECTIVE": "an organized group with role graph, membership, quorum, and collective-decision semantics",
    "DATA": "a dataset whose content, schema, partitions, lineage, and immutability are the represented subject",
    "ENV": "an execution environment whose software, dependencies, configuration, resources, and reproduction boundary are represented",
    "EVENT": "a represented spatiotemporal occurrence binding time, space, action, and payload",
    "GRAPH": "a collection whose vertices, edges, ordering, lineage, and closure are the represented subject",
    "HARDWARE": "an execution substrate or device inventory with topology, capacity, allocation, and observation envelopes",
    "HARNESS": "an execution scaffold whose instrumented channels, declared gaps, tools, effects, and transcript are the represented subject",
    "HUMAN": "a living-person and human-accountability termination root",
    "HYPER": "a composite entity whose directed operands, dependency cone, ceiling, and absorption rules are represented",
    "IDENTITY": "a bearer-to-role binding with occupancy, scope, presentation, and lifecycle semantics",
    "MODEL": "trained parameter artifacts with architecture binding, forward execution, evaluation, and challenge semantics",
    "OWNER": "an ownership relation linking an actor to held objects, rights, duties, and accountability",
    "RECEIPT": "a portable evidence record binding a subject, execution, prerequisites, and replay",
    "ROLE": "an authority-bearing role class with bearer eligibility, occupancy, permissions, and lifecycle",
    "SIM": "a generative simulation with state, transitions, channels, model-relative causality, and isolation boundary",
    "SPACE": "a spatial, network, or storage coordinate domain with layout and migration semantics",
    "TIME": "a temporal interval, sequence, clock, or epoch coordinate with ordering semantics",
    "TOKEN": "a cryptographic or computational token holding with issuance-key, scope, tenure, lease, and status semantics",
    "TRAIN": "a training run with configuration, checkpoints, batches, optimization, updates, and replay",
    "VERIFIER": "a checking mechanism with exact identity, decision procedure, execution rules, and bounded replay"
}


def _canonical_digest(value: Any) -> str:
    return "sha256:" + sha256(
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    ).hexdigest()


def _source_coordinate_digest(
    object_id: str,
    primary: str,
    paths: tuple[str, ...],
    representation_role: str,
    necessity_reason: str,
    consequence_boundary: str,
    specializations: tuple[str, ...],
    root_role_decisions: tuple[tuple[str, str, str], ...],
) -> str:
    return _canonical_digest(
        {
            "object_id": object_id,
            "primary": primary,
            "owned_paths": list(paths),
            "representation_role": representation_role,
            "necessity_reason": necessity_reason,
            "consequence_boundary": consequence_boundary,
            "specializations": list(specializations),
            "root_role_decisions": [
                {"kind": kind, "status": status, "reason": reason}
                for kind, status, reason in root_role_decisions
            ],
        }
    )


def _question(
    kind: str,
    status: str,
    explicit_exclusion_reason: str = "",
) -> tuple[str, str, str]:
    """Construct no inferred meaning; callers literally name every question."""

    return kind, status, explicit_exclusion_reason


def _record(
    group: str,
    object_id: str,
    expected_primary: str,
    expected_owned_paths: tuple[str, ...],
    representation_role: str,
    necessity_reason: str,
    consequence_boundary: str,
    expected_specializations: tuple[str, ...],
    expected_root_role_decisions: tuple[tuple[str, str, str], ...],
    selections: tuple[tuple[str, str, str], ...],
) -> ExperimentsHardwareOriginalKindAudit:
    if tuple(kind for kind, _status, _reason in selections) != (
        ORIGINAL_NON_OBJECT_KINDS
    ):
        raise AssertionError(object_id + " original-kind question order differs")
    if any(
        status not in {APPLIES, DOES_NOT_APPLY, UNRESOLVED}
        for _kind, status, _reason in selections
    ):
        raise AssertionError(object_id + " contains an invalid audit status")
    scope_reason = (
        representation_role
        + " Necessity: "
        + necessity_reason
        + " Consequence boundary: "
        + consequence_boundary
    )
    source_decisions = {
        (kind, status): reason
        for kind, status, reason in expected_root_role_decisions
    }
    questions = []
    for kind, status, explicit_exclusion_reason in selections:
        if status == APPLIES:
            decision_reason = source_decisions.get((kind, APPLIES))
            role_basis = (
                " The feature-near source explicitly accumulates this role: "
                + decision_reason
                if decision_reason is not None
                else " The source-owned declaration explicitly establishes this "
                     "as the row's original primary or specialization."
            )
            reason = (
                scope_reason
                + role_basis
                + " This establishes applicability only, not mechanism truth or "
                  "higher-tier conformance."
            )
        elif status == DOES_NOT_APPLY:
            if not explicit_exclusion_reason.strip():
                raise AssertionError(
                    object_id + ":" + kind + " exclusion lacks a source reason"
                )
            if source_decisions.get((kind, DOES_NOT_APPLY)) != (
                explicit_exclusion_reason
            ):
                raise AssertionError(
                    object_id + ":" + kind + " exclusion is not source-bound"
                )
            reason = (
                scope_reason
                + " Feature-near source-bound exclusion for "
                + kind
                + ": "
                + explicit_exclusion_reason
            )
        else:
            if explicit_exclusion_reason:
                raise AssertionError(
                    object_id + ":" + kind + " unresolved item carries exclusion"
                )
            reason = (
                scope_reason
                + " No feature-near source decision establishes or refutes whether "
                  "this exact row itself is "
                + _KIND_CRITERIA[kind]
                + ". Referenced inputs, outputs, subjects, consequences, and "
                  "operands are not role equivalence, so "
                + kind
                + " remains UNRESOLVED."
            )
        questions.append(
            ExperimentsHardwareOriginalKindQuestion(kind, status, reason)
        )
    paths = tuple(expected_owned_paths)
    root_decisions = tuple(expected_root_role_decisions)
    return ExperimentsHardwareOriginalKindAudit(
        group=group,
        object_id=object_id,
        expected_primary=expected_primary,
        expected_owned_paths=paths,
        expected_owned_path_set_digest=owned_path_set_digest(paths),
        expected_representation_role=representation_role,
        expected_necessity_reason=necessity_reason,
        expected_consequence_boundary=consequence_boundary,
        expected_specializations=tuple(expected_specializations),
        expected_root_role_decisions=root_decisions,
        expected_source_coordinate_digest=_source_coordinate_digest(
            object_id,
            expected_primary,
            paths,
            representation_role,
            necessity_reason,
            consequence_boundary,
            tuple(expected_specializations),
            root_decisions,
        ),
        scope_reason=scope_reason,
        questions=tuple(questions),
    )


_REGISTRY_DELEGATED_ORIGINAL_KINDS = tuple(
    kind for kind in ORIGINAL_NON_OBJECT_KINDS if kind != "DATA"
)
_REGISTRY_DELEGATED_ROOT_DECISIONS = tuple(
    (
        kind,
        APPLIES,
        "src/verifier/hardware/registry.py accepts caller-supplied profile objects "
        "and performs overridable self.register and cls(...) dispatch; the unsealed "
        "runtime boundary is not established to exclude "
        + kind
        + " behavior, so effect-first admission retains the role without asserting "
        "occurrence or authority.",
    )
    for kind in _REGISTRY_DELEGATED_ORIGINAL_KINDS
)


EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS = (
    _record(
        "hardware-interop",
        "vstd-accelerator-profile-registry",
        "DATA",
        (
            "src/verifier/hardware/registry.py",
        ),
        "Mutable accelerator profile catalog with unsealed Python construction and lookup dispatch.",
        "Construction accepts caller-supplied profile objects, invokes overridable self.register, and classmethods dispatch through cls; all delegated consequence roles remain explicit while catalog validation and lookup policy stay bounded.",
        "Applicability retains obligations without asserting any delegated effect occurred; catalog presence or PASS-shaped data establishes no device fact, caller identity, custody, physical actuation, financial effect, publication, release, or external authority.",
        (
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
        _REGISTRY_DELEGATED_ROOT_DECISIONS,
        (
            _question("ACTOR", APPLIES),
            _question("AGENT", APPLIES),
            _question("ARCH", APPLIES),
            _question("BENCH", APPLIES),
            _question("BOT", APPLIES),
            _question("COLLECTIVE", APPLIES),
            _question("DATA", APPLIES),
            _question("ENV", APPLIES),
            _question("EVENT", APPLIES),
            _question("GRAPH", APPLIES),
            _question("HARDWARE", APPLIES),
            _question("HARNESS", APPLIES),
            _question("HUMAN", APPLIES),
            _question("HYPER", APPLIES),
            _question("IDENTITY", APPLIES),
            _question("MODEL", APPLIES),
            _question("OWNER", APPLIES),
            _question("RECEIPT", APPLIES),
            _question("ROLE", APPLIES),
            _question("SIM", APPLIES),
            _question("SPACE", APPLIES),
            _question("TIME", APPLIES),
            _question("TOKEN", APPLIES),
            _question("TRAIN", APPLIES),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-artifact-first-mechanism-study",
        "POLICY",
        (
            "experiments/artifact_first_mechanisms/README.md",
            "experiments/artifact_first_mechanisms/experiment.json",
            "experiments/artifact_first_mechanisms/reverification/ROUND2_DESIGN_NOTE.md",
        ),
        "Non-normative artifact-first mechanism hypotheses, workflow record and second-round design boundary.",
        "Open TRUST, ROT, RUST and hidden-witness questions require explicit hypotheses, falsification conditions and non-claims rather than inheriting normative status from adjacent VSTD mechanisms.",
        "These files implement none of the open mechanisms, authenticate no observation and do not change the normative architecture or serialized receipt vocabulary.",
        (
            "PROTOCOL",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-artifact-trace-protocol",
        "PROTOCOL",
        (
            "src/verifier/hardware/tracers.py",
        ),
        "Entropy and carrier callback protocol with recorded trace observations and effects.",
        "The source submits callbacks, observes results, and crosses a fallible operation boundary that needs explicit effect and transaction roles.",
        "Callbacks are unsandboxed and the operation is not atomic; no identity, durable history, physical actuation, or financial effect is established.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
            "TRANSACTION",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-authority-composition-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/authority_composition.py",
        ),
        "Finite authority-state composition verifier.",
        "Authority composition has participant and policy semantics beyond generic structural verification.",
        "Supplied states do not prove runtime identity, permissions, liveness, or actual enforcement.",
        (
            "POLICY",
            "PROTOCOL",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-bounded-completeness-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/bounded_completeness.py",
        ),
        "Exact finite-denominator completeness verifier.",
        "Completeness is meaningful only relative to an explicit selected denominator and policy.",
        "Passing that denominator does not establish completeness outside the selected scope.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-component-index-storage",
        "DATA",
        (
            "src/verifier/interoperability/component_index.py",
        ),
        "Bounded local component-index acquisition, measurement, search, and publication.",
        "The index reads and writes selected storage under explicit decision and failure rules, requiring observation and transaction roles.",
        "The index is unsigned static data; exclusive creation is not fsync durability, distributed atomicity, or authoritative history.",
        (
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
            "TRANSACTION",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", APPLIES),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-experiment-catalog-records",
        "DATA",
        (
            "experiments/INDEX.md",
            "experiments/README.md",
        ),
        "Repository experiment navigation, declared study state and interpretation boundary.",
        "The experiment estate needs an exact catalog owner so generated index membership cannot be mistaken for normative or executable package coverage.",
        "Catalog presence proves no hypothesis, reproduction, publication, current execution or VSTD verdict.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", APPLIES),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-generic-accelerator-evidence-sensor",
        "SENSOR",
        (
            "src/verifier/hardware/adapters/base.py",
            "src/verifier/hardware/adapters/generic.py",
            "src/verifier/hardware/adapters/intel.py",
        ),
        "Bounded generic and Intel accelerator observation normalization.",
        "The adapters acquire and normalize accelerator observations and units, so their SENSOR and MEASUREMENT consequences must be explicit.",
        "Fixture or caller-supplied observations are not live calibrated sensing, attestation, custody, or control.",
        (
            "MEASUREMENT",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-geometry-consistency-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/geometry_conflicts.py",
            "src/verifier/interoperability/geometry_constraints.py",
        ),
        "Finite geometry-constraint and conflict verifier.",
        "The sources decide consistency under explicit geometry policy instead of representing physical geometry.",
        "Formula consistency is not physical geometry, sensing, control, or real-world safety.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-github-verdict-neutrality-study-record",
        "DATA",
        (
            "experiments/github_verdict_neutrality/experiment.json",
        ),
        "Retained bounded study record for verdict-neutral normalized GitHub events.",
        "The completed study records exact platform-event inputs and the rule that platform success has no verification effect, so it must remain distinct from generic documentation and live platform observation.",
        "The checked-in record is not a fresh GitHub observation, authenticated platform history, correctness verdict, publication event or release authority.",
        (
            "POLICY",
            "PROTOCOL",
        ),
        (
            ("RECEIPT", "APPLIES", "The checked-in experiment JSON preserves bounded observation and workflow-event claims, so receipt obligations remain necessary even though the file is not a structurally typed namespace RECEIPT."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", APPLIES),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-global-cycle-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/global_cycle_assessment.py",
        ),
        "Finite global-graph cycle and closure verifier.",
        "Cycle assessment derives bounded graph measurements under explicit policy.",
        "The selected graph is not proof of runtime completeness or real causal structure.",
        (
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-graph-topology-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/graph_topology.py",
        ),
        "Selected topology and source-hash measurement verifier.",
        "The mechanism observes and measures supplied graph structure under explicit acceptance policy.",
        "Supplied graph structure and local hashes do not establish runtime or physical causal truth.",
        (
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-hardware-accounting-continuity-ledger",
        "LEDGER",
        (
            "src/verifier/hardware/continuity.py",
        ),
        "Ordered hardware accounting events and fork, reset, and continuity rules.",
        "The source owns relied-on event order and correction semantics, requiring an explicit LEDGER boundary.",
        "Caller-supplied in-memory events and test signatures are not durable or externally anchored history.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-hardware-attestation-verifier",
        "VERIFIER",
        (
            "src/verifier/hardware/attestation.py",
        ),
        "Bounded hardware challenge, key, signature, and attestation-policy verifier.",
        "Attestation decisions depend on an explicit protocol and policy rather than generic verification alone.",
        "Its test authentication does not establish freshness, real provider identity, or live hardware possession.",
        (
            "POLICY",
            "PROTOCOL",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-hardware-claim-conformance-policy",
        "POLICY",
        (
            "src/verifier/hardware/claims.py",
            "src/verifier/hardware/conformance.py",
        ),
        "Hardware claim implications, prohibited inferences, and conformance decision rules.",
        "Claim implication and conformance are normative decision policy, not generic hardware data.",
        "A bounded conformance decision is not physical verification, custody, ownership, or financial qualification.",
        (),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-hardware-evidence-records",
        "RECEIPT",
        (
            "src/verifier/hardware/canonical.py",
            "src/verifier/hardware/models.py",
            "src/verifier/hardware/schema.py",
        ),
        "Canonical hardware resource, evidence, accounting, and receipt records.",
        "The records carry resource quantities, retained accounting state, signed protocol fields, and asset claims that require explicit accumulated roles.",
        "Well-formed records do not establish live observation, actual backing, custody, authority, or durable authoritative history.",
        (
            "ASSET",
            "LEDGER",
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-hardware-provenance-graph-attachment",
        "TRANSACTION",
        (
            "src/verifier/hardware/provenance.py",
        ),
        "Validated multi-record hardware evidence attachment to a provenance graph.",
        "Attaching evidence performs a bounded multi-record mutation with preconditions and asset and measurement consequences.",
        "The mutation is in-memory, nonconcurrent, and nondurable; it establishes neither custody or backing nor live physical or financial effect.",
        (
            "ASSET",
            "MEASUREMENT",
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-hardware-public-api",
        "HARDWARE",
        (
            "src/verifier/hardware/__init__.py",
            "src/verifier/hardware/adapters/__init__.py",
        ),
        "Public hardware evidence namespace and adapter export surface.",
        "The public hardware namespace needs an exact source owner instead of inheriting every consequence of a broad package catchall.",
        "Import and export representation only; it establishes no observation, attestation, control, custody, or physical truth.",
        (),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", APPLIES),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-hardware-receipt-validator",
        "VERIFIER",
        (
            "src/verifier/hardware/validation.py",
        ),
        "Bounded policy validation of supplied hardware receipts.",
        "Receipt validation is a distinct decision mechanism and must not be folded into the receipt record owner.",
        "Receipt validation does not prove live hardware, independent observation, ownership, custody, or backing.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-interoperability-component-catalog",
        "DATA",
        (
            "src/verifier/interoperability/catalog.py",
            "src/verifier/interoperability/reference_catalog.py",
        ),
        "Component identities, lifecycle declarations, reference entries, and planning policy.",
        "The catalog records policy-governed component metadata but does not perform component operations.",
        "Catalog entries do not import, fetch, install, execute, purchase, or qualify a component.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", APPLIES),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-interoperability-public-api",
        "VERIFIER",
        (
            "src/verifier/interoperability/__init__.py",
        ),
        "Public interoperability verification export surface.",
        "The interoperability namespace needs an exact owner without inheriting every consequence of the implementations it exports.",
        "Export reachability alone establishes no component execution, formation, transport, or authority.",
        (),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-interoperability-validation-planning-policy",
        "POLICY",
        (
            "src/verifier/interoperability/control_surface.py",
            "src/verifier/interoperability/execution_readiness.py",
        ),
        "Validation-hole, candidate, and execution-readiness planning policy.",
        "These sources select and classify future validation work without performing that work.",
        "Planning output is not executed evidence, acceptance, authority, or component qualification.",
        (),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-proposition-transfer-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/proposition_transfer.py",
        ),
        "Finite proposition-transfer and refusal verifier.",
        "Proposition transfer applies explicit semantic policy across declared surfaces.",
        "Pure semantic transfer performs no transport, mutation, transaction, or downstream enforcement.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-provider-control-plane-evidence-protocol",
        "PROTOCOL",
        (
            "src/verifier/hardware/adapters/provider.py",
            "src/verifier/hardware/provider_evidence.py",
        ),
        "Provider evidence exchange, signed-fixture handling, expiry, and observation normalization.",
        "Provider evidence crosses a message boundary and applies acquisition, timing, and decision rules that generic hardware ownership would hide.",
        "Test HMAC and supplied provider records do not prove fresh physical state, external identity, assets, or financial authority.",
        (
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-relation-boundary-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/relation_boundary.py",
        ),
        "Finite relation and facet-boundary verifier.",
        "Relation admission applies explicit semantic policy to one selected mapping.",
        "A bounded mapping does not establish general equivalence, causal relation, or completeness.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-runtime-authority-correspondence",
        "VERIFIER",
        (
            "src/verifier/interoperability/runtime_authority_correspondence.py",
        ),
        "Bounded derivation-process exchange, ordered trace, and authority-correspondence verifier.",
        "The mechanism launches a process, observes messages, retains ordered history, and applies transactional authority policy.",
        "A subprocess is not a sandbox or deployment, and this mechanism is not an AGENT, ROBOT, FINBOT, physical controller, or financial authority.",
        (
            "ACTUATOR",
            "LEDGER",
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
            "SENSOR",
            "TRANSACTION",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-selected-digest-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/selected_execution.py",
        ),
        "Selected-host allowlist and fixed-source-digest verifier.",
        "Execution selection applies explicit admission policy before one bounded local call.",
        "An in-process digest check is not a sandbox, package installer, plugin boundary, or network authority.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-silo-composition-qualification",
        "VERIFIER",
        (
            "src/verifier/interoperability/composition_qualification.py",
        ),
        "Selected silo artifact acquisition, measurement, and bounded composition qualification.",
        "The mechanism reads source bytes and applies protocol and policy conditions to the resulting observations.",
        "Local reads are not an atomic storage snapshot, runtime composition, or authenticated transport.",
        (
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
            "SENSOR",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-source-grounding-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/source_grounding.py",
        ),
        "Bounded source-grounding interpretation verifier.",
        "Grounding is a policy-selected semantic check rather than generic interoperability structure.",
        "It does not establish authorship, independence, complete history, or universal interpretation.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-temporal-comb-measurement",
        "MEASUREMENT",
        (
            "src/verifier/hardware/time_comb.py",
        ),
        "Bounded timestamp, jitter, spacing, and temporal-policy measurement.",
        "The source computes timing quantities and applies acceptance policy, so measurement and policy remain explicit.",
        "Supplied timestamps do not establish an authenticated live clock or hardware timing channel.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-typed-formation-certificate-producer",
        "VERIFIER",
        (
            "src/verifier/interoperability/formation_producer.py",
        ),
        "Bounded typed-formation certificate production from supplied inputs.",
        "Certificate production applies formation policy and needs a separate owner from certificate checking and receipt replay.",
        "Certificate production is not acceptance, independent verification, or authority.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-typed-formation-checker",
        "VERIFIER",
        (
            "src/verifier/interoperability/formation_checker.py",
            "src/verifier/interoperability/formation_mechanism.py",
        ),
        "Retained-source digest recomputation and finite typed-formation checking.",
        "The checker acquires retained bytes and derives bounded measurements under explicit formation policy.",
        "A source digest is not runtime attestation, execution correspondence, completeness, or independent authority.",
        (
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-typed-formation-receipt",
        "RECEIPT",
        (
            "src/verifier/interoperability/formation_receipt.py",
            "src/verifier/interoperability/formation_storage.py",
        ),
        "Portable package-subject typed-formation receipt and retained inspection.",
        "The sources define and replay a receipt for a selected package subject and therefore require the namespace's fixed hardware and subject operands.",
        "Supplied dictionaries and replay establish neither durable storage, independent observation, history, execution, nor formation authority.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-typed-formation-wire-protocol",
        "PROTOCOL",
        (
            "src/verifier/interoperability/formation_wire.py",
        ),
        "Bounded typed-formation grammar and portable encoding rules.",
        "Formation wire compatibility is a protocol-policy concern distinct from checking a formation claim.",
        "Grammar validity establishes neither formation truth nor subject authority.",
        (
            "POLICY",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "hardware-interop",
        "vstd-untraversability-verifier",
        "VERIFIER",
        (
            "src/verifier/interoperability/untraversable.py",
        ),
        "Trusted-callback controller and finite untraversability observer.",
        "The mechanism submits and controls callbacks, observes results, and decides a bounded failure-sensitive transaction.",
        "Cooperative callbacks and finite observer closure do not establish sandbox confinement or real-world control safety.",
        (
            "ACTUATOR",
            "CONTROLLER",
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
            "TRANSACTION",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-architecture-documents",
        "ARCH",
        (
            "experiments/verifier_guided_sat/ARCHITECTURE.md",
            "experiments/verifier_guided_sat/README.md",
            "experiments/verifier_guided_sat/VERIFIER_OBJECT_CONTRACT.md",
        ),
        "Verifier-guided SAT dataflow, public layout and experiment-local verifier-object contract.",
        "The benchmark's LM, route, solver, native-verifier and record boundaries need one readable architecture that preserves their distinct evidence and failure semantics.",
        "Architecture and contract prose neither invokes a MODEL nor proves a solver, verifier, endpoint, dependency, benchmark result or VSTD conformance claim.",
        (
            "POLICY",
            "PROTOCOL",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "These files describe the verifier-guided SAT benchmark but do not execute a comparison, bind benchmark data to a verifier, or emit a benchmark result."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", APPLIES),
            _question("BENCH", DOES_NOT_APPLY, "These files describe the verifier-guided SAT benchmark but do not execute a comparison, bind benchmark data to a verifier, or emit a benchmark result."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-artifact-audit",
        "VERIFIER",
        (
            "experiments/verifier_guided_sat/artifact-manifest.json",
            "experiments/verifier_guided_sat/engineering-surface.json",
            "experiments/verifier_guided_sat/verifier_guided_sat/audit.py",
        ),
        "Public-text leakage scan, engineering-surface census and exact experiment-artifact digest manifest materialization.",
        "Distributable experiment boundaries depend on current file acquisition, explicit exclusion policy and deterministic derived records rather than an unchecked directory copy.",
        "The scanner and retained outputs cover only enumerated patterns and files; they are not confidentiality proof, code review, current rerun, publication, release or benchmark validity.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
            "TRANSACTION",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The audit inventories benchmark artifacts and scans public text, but it neither executes benchmark arms nor compares a bound verifier and dataset."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The audit inventories benchmark artifacts and scans public text, but it neither executes benchmark arms nor compares a bound verifier and dataset."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-baseline-encoding-policy",
        "POLICY",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/baselines.py",
        ),
        "Complete bounded Arm-A route encodings for stable matching, graph isomorphism and integer factorization.",
        "A comparison baseline needs independently justified domain-complete encodings within the selected generator bounds rather than using a held-out MODEL proposal as its own control.",
        "Route construction does not execute SAT, prove an encoding theorem, establish native-verifier soundness or generalize beyond the three bounded generators.",
        (),
        (
            ("BENCH", "DOES_NOT_APPLY", "canonical_route supplies one input policy for Arm A but does not execute or compare any benchmark trial."),
            ("HARNESS", "DOES_NOT_APPLY", "The module constructs deterministic routes but does not orchestrate their solver or native-verifier execution."),
            ("VERIFIER", "DOES_NOT_APPLY", "The baseline encoders emit route declarations and contain no acceptance predicate for a candidate or result envelope."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "canonical_route supplies one input policy for Arm A but does not execute or compare any benchmark trial."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", DOES_NOT_APPLY, "The module constructs deterministic routes but does not orchestrate their solver or native-verifier execution."),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", DOES_NOT_APPLY, "The baseline encoders emit route declarations and contain no acceptance predicate for a candidate or result envelope."),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-benchmark-controller",
        "BENCH",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/benchmark.py",
        ),
        "Mode-selected corpus, freeze, MODEL, harness, verifier, metric and result-file orchestration.",
        "A benchmark controller chooses consequential execution order, one-request stop conditions and output publication, so model transport, current observations and partial failure cannot be hidden behind a CLI success code.",
        "The controller is unsandboxed and writes local files; it does not authorize an endpoint, prove MODEL confinement or identity, create a BOT, control physical hardware, transact money, publish results or establish any success classification without validated trial evidence.",
        (
            "ACTUATOR",
            "CONTROLLER",
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
            "SENSOR",
            "TRANSACTION",
        ),
        (
            ("HARNESS", "APPLIES", "benchmark.main selects modes, corpus rows, prompts, MODEL transport, trial execution, aggregation, validation, and bounded stop behavior."),
            ("MODEL", "DOES_NOT_APPLY", "The controller can instantiate and call an environment-selected backend, but it contains no MODEL weights or inference implementation and explicitly withholds model identity."),
            ("RECEIPT", "APPLIES", "The controller materializes baseline and live result envelopes to a selected local output only after composing their trial records and aggregate fields."),
            ("TIME", "APPLIES", "The controller captures UTC start/completion coordinates and perf_counter_ns preparation and end-to-end durations for the result envelope."),
            ("VERIFIER", "APPLIES", "Its validate mode invokes fail-closed result replay and converts any reported validation error into a nonzero command outcome."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", APPLIES),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", APPLIES),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", DOES_NOT_APPLY, "The controller can instantiate and call an environment-selected backend, but it contains no MODEL weights or inference implementation and explicitly withholds model identity."),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-canonical-artifact-io",
        "TRANSACTION",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/canonical.py",
        ),
        "Deterministic JSON serialization, hashing and plain or gzip local artifact reads and writes.",
        "Digest binding and artifact publication require exact byte, path, replacement and decoding semantics rather than generic data ownership.",
        "Writes are neither exclusive nor atomic or fsync-durable, digests authenticate no source, reads trust the selected path, and no physical or financial effect is claimed.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "SENSOR",
        ),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-environment-declarations",
        "ENV",
        (
            "experiments/verifier_guided_sat/.gitignore",
            "experiments/verifier_guided_sat/requirements-experiment.txt",
            "experiments/verifier_guided_sat/selected-tools.lock",
        ),
        "Experiment-local generated-file exclusions, dependency pins and selected runtime/tool records.",
        "Reproduction and blocked-runtime interpretation require explicit tool and dependency coordinates without importing them into Verifier's mandatory runtime.",
        "Declarations do not install, authenticate, load or isolate any dependency, MODEL, solver or verifier and do not prove the recorded environment existed for a run.",
        (
            "POLICY",
            "PROTOCOL",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "Dependency pins, tool selections, and ignore rules describe an experiment environment but do not bind DATA to a VERIFIER or perform a benchmark comparison."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "Dependency pins, tool selections, and ignore rules describe an experiment environment but do not bind DATA to a VERIFIER or perform a benchmark comparison."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", APPLIES),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-freeze-ledger",
        "LEDGER",
        (
            "experiments/verifier_guided_sat/freeze-lineage.json",
            "experiments/verifier_guided_sat/freeze-manifest.json",
            "experiments/verifier_guided_sat/verifier_guided_sat/freeze.py",
        ),
        "Pre-held-out file, verifier-contract, solver-configuration and threshold freeze creation, validation and retained lineage.",
        "The benchmark's anti-tuning claim depends on an ordered digest-bound history, explicit authority boundary and mismatch handling rather than a mutable status label.",
        "Local replacement of the freeze file is not append-only, externally witnessed or tamper-proof; retained lineage does not prove no omitted run, current enforcement, model identity or benchmark success.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
            "SENSOR",
            "TRANSACTION",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The freeze ledger constrains later held-out benchmark execution but does not itself run a benchmark trial or compute a benchmark result."),
            ("RECEIPT", "APPLIES", "freeze-manifest.json and freeze-lineage.json retain digest-bound evidence of the selected files, contracts, solver configuration, thresholds, and lineage."),
            ("TIME", "APPLIES", "create_freeze records a UTC freeze date and preserves the benchmark timing procedure whose temporal boundary is part of the anti-tuning claim."),
            ("VERIFIER", "APPLIES", "validate_freeze recomputes file, verifier-contract, and solver-configuration digests and returns explicit mismatches fail closed."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The freeze ledger constrains later held-out benchmark execution but does not itself run a benchmark trial or compute a benchmark result."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-independent-record-validator",
        "VERIFIER",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/independent_validation.py",
        ),
        "Separately implemented record rehash, graph validation, SAT replay, candidate decoding and native-verdict replay.",
        "Producer and consumer agreement is useful only when the consumer avoids the producer's canonicalizer, compiler, binding and solver-adapter code and preserves replay failures explicitly.",
        "The consumer still shares the selected SAT binary and native verifier, runs in process without hostile isolation, and proves neither implementation independence in general nor semantic truth beyond its exact checks.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The independent consumer replays one supplied benchmark record but does not select the corpus, execute benchmark arms, or classify aggregate results."),
            ("GRAPH", "APPLIES", "_validate_graph independently checks artifact and transformation arrays, payload bindings, ports, references, sizes, digests, and claim statuses."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The independent consumer replays one supplied benchmark record but does not select the corpus, execute benchmark arms, or classify aggregate results."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", APPLIES),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-instance-corpus",
        "DATA",
        (
            "experiments/verifier_guided_sat/instances/manifest.json",
            "experiments/verifier_guided_sat/verifier_guided_sat/instances.py",
        ),
        "Deterministic 60-instance benchmark corpus materialization, digest binding, loading and role selection.",
        "Development and held-out denominators must be explicit and byte-bound so missing, duplicated or mutated instances cannot silently change the benchmark question.",
        "Seeded materialization and digest checks do not establish distribution representativeness, hidden-answer absence, native-verifier soundness, independent selection or current execution.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
            "TRANSACTION",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The manifest and loader own the benchmark DATA denominator but perform no solver/verifier comparison and therefore are not themselves a BENCH."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The manifest and loader own the benchmark DATA denominator but perform no solver/verifier comparison and therefore are not themselves a BENCH."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", APPLIES),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-metric-contract",
        "MEASUREMENT",
        (
            "experiments/verifier_guided_sat/metrics.schema.json",
            "experiments/verifier_guided_sat/verifier_guided_sat/metrics.py",
        ),
        "Trial-metric schema and correctness-first aggregation across arms and domains.",
        "Performance interpretation requires explicit units, missing-value behavior, domain grouping and aggregation rules instead of treating every available number as comparable evidence.",
        "Schema-valid or aggregated telemetry does not prove measurement accuracy, clock comparability, causal speedup, solver difficulty, accepted-candidate correctness or a complete trial denominator.",
        (
            "POLICY",
            "PROTOCOL",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The metric schema and aggregator interpret supplied trial rows but do not execute the verifier/data comparison that produces those rows."),
            ("TIME", "APPLIES", "The schema and aggregator define nanosecond timing fields, component medians, missing-value behavior, and end-to-end temporal summaries."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The metric schema and aggregator interpret supplied trial rows but do not execute the verifier/data comparison that produces those rows."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-model-endpoint-harness",
        "HARNESS",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/lm_backend.py",
        ),
        "Environment-configured one-shot OpenAI-compatible MODEL request, response parsing and usage/timing observation.",
        "A real MODEL boundary crosses credential, endpoint, request, timeout, response-shape and telemetry semantics that static prompts or fixture completions cannot discharge.",
        "The unsandboxed client neither identifies nor confines the MODEL, proves response truth or determinism, creates an AGENT or BOT, controls physical hardware, makes financial decisions, retries requests or establishes a completed benchmark trial.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
            "SENSOR",
            "TRANSACTION",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The client provides MODEL transport for benchmark arms but neither selects instances nor executes solver/verifier comparisons or aggregates outcomes."),
            ("MODEL", "DOES_NOT_APPLY", "OpenAICompatibleBackend sends requests to a separately configured endpoint; it is not the remote model, and its public configuration withholds model identity."),
            ("TIME", "APPLIES", "complete_json measures request latency with perf_counter_ns on both successful and failed transport paths."),
            ("TOKEN", "APPLIES", "LmObservation preserves separately typed prompt-token and completion-token counts when the endpoint returns integer usage telemetry."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The client provides MODEL transport for benchmark arms but neither selects instances nor executes solver/verifier comparisons or aggregates outcomes."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", APPLIES),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", DOES_NOT_APPLY, "OpenAICompatibleBackend sends requests to a separately configured endpoint; it is not the remote model, and its public configuration withholds model identity."),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", APPLIES),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-model-prompt-policy",
        "POLICY",
        (
            "experiments/verifier_guided_sat/prompts/arm_b.txt",
            "experiments/verifier_guided_sat/prompts/arm_c.txt",
            "experiments/verifier_guided_sat/prompts/system.txt",
            "experiments/verifier_guided_sat/verifier_guided_sat/prompts.py",
        ),
        "Frozen generic MODEL prompt templates, selected-input rendering and one-request arm contract.",
        "Prompt bytes directly shape the bounded MODEL interaction and held-out comparison, so their scope and freeze policy must remain explicit even though they perform no request themselves.",
        "Rendering text does not execute or confine a MODEL, establish model identity, create an AGENT or BOT, validate output, or support a performance or safety claim.",
        (
            "PROTOCOL",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The prompt templates are frozen benchmark inputs, not an execution or result of the benchmark itself."),
            ("HARNESS", "DOES_NOT_APPLY", "Prompt loading and rendering prepare text but do not invoke, bound, retry, or isolate the MODEL execution path."),
            ("MODEL", "DOES_NOT_APPLY", "Prompt text and its renderer influence a MODEL request but contain no model weights, inference engine, or model execution."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The prompt templates are frozen benchmark inputs, not an execution or result of the benchmark itself."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", DOES_NOT_APPLY, "Prompt loading and rendering prepare text but do not invoke, bound, retry, or isolate the MODEL execution path."),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", DOES_NOT_APPLY, "Prompt text and its renderer influence a MODEL request but contain no model weights, inference engine, or model execution."),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-native-verifier-adapters",
        "VERIFIER",
        (
            "experiments/verifier_guided_sat/AlgoTuneTasks/__init__.py",
            "experiments/verifier_guided_sat/AlgoTuneTasks/base.py",
            "experiments/verifier_guided_sat/vendor/algotune/graph_isomorphism/graph_isomorphism.py",
            "experiments/verifier_guided_sat/vendor/algotune/integer_factorization/integer_factorization.py",
            "experiments/verifier_guided_sat/vendor/algotune/stable_matching/stable_matching.py",
            "experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py",
        ),
        "Exact vendored AlgoTune predicates, source-visible compatibility namespace, candidate invocation and bounded observation wrapper.",
        "Accepted-candidate evidence depends on the exact dynamically loaded predicate, instance and candidate bytes, diagnostic capture and explicit exception handling.",
        "In-process execution has no hard timeout or memory sandbox; acceptance is bounded to the implemented predicate and proves neither predicate soundness, global witness existence, domain specification equivalence nor independent authority.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
            "SENSOR",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "These adapters supply the benchmark's native acceptance predicates but do not own the corpus, arm comparison, or aggregate benchmark conclusion."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "These adapters supply the benchmark's native acceptance predicates but do not own the corpus, arm comparison, or aggregate benchmark conclusion."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-noise-measurement",
        "MEASUREMENT",
        (
            "experiments/verifier_guided_sat/development-noise.json",
            "experiments/verifier_guided_sat/verifier_guided_sat/noise.py",
        ),
        "Repeated development-domain timing observations and preregistered aggregate-improvement threshold derivation.",
        "A speed hypothesis needs an explicit clock, repeated sample policy and uncertainty threshold rather than a single unqualified elapsed duration.",
        "The retained machine-local sample is not fresh, cross-machine calibration, held-out evidence, a live-load estimate or proof that future timing variance remains inside the threshold.",
        (
            "ACTUATOR",
            "POLICY",
            "SENSOR",
        ),
        (
            ("BENCH", "APPLIES", "measure_development_noise repeatedly executes the Arm-A verifier/data path across the development corpus to establish a benchmark variability threshold."),
            ("HARNESS", "APPLIES", "The measurement loop selects instances, loads their verifier, repeats bounded trials, and aggregates their observations under one fixed procedure."),
            ("TIME", "APPLIES", "The mechanism samples perf_counter_ns, derives per-instance medians and relative median absolute deviation, and emits an explicit timing threshold."),
            ("VERIFIER", "DOES_NOT_APPLY", "The noise procedure invokes existing native verifiers through the trial harness but adds no independent acceptance predicate or verifier verdict of its own."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", APPLIES),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", APPLIES),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", DOES_NOT_APPLY, "The noise procedure invokes existing native verifiers through the trial harness but adds no independent acceptance predicate or verifier verdict of its own."),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-package-marker",
        "DATA",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/__init__.py",
        ),
        "Inert non-normative experiment package marker.",
        "The marker needs an exact owner so it cannot inherit live MODEL, solver, verifier or effect roles from a directory catch-all.",
        "It performs no benchmark, inference, verification, observation, write, network request, physical action or financial action.",
        (),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", APPLIES),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-provenance-record-binding",
        "VERIFIER",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py",
        ),
        "Non-normative experiment record, artifact-payload provenance graph, bounded claim status and producer-side replay validation.",
        "Instance, MODEL observation, route, formula, solver, candidate and native verdict need exact digest and causal-stage binding so one artifact cannot be transplanted into another trial.",
        "The record is not a new VSTD wire receipt, durable ledger, independent witness or proof of native-verifier soundness; graph VALID authenticates stored bytes only and every unsuccessful route remains UNKNOWN about the domain.",
        (
            "ACTUATOR",
            "LEDGER",
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The binding module serializes and replays one trial record but does not execute the benchmark denominator or compare its arms."),
            ("EVENT", "APPLIES", "_build_graph records ordered workload-execution and evaluation transformations that connect each causal stage of the observed trial."),
            ("GRAPH", "APPLIES", "The module builds a ProvenanceHypergraph, binds every artifact payload, checks structure and acyclicity, and rejects unknown graph references."),
            ("RECEIPT", "APPLIES", "build_record emits a digest-bound evidence record and validate_record replays it, so receipt obligations remain applicable despite the explicit non-normative wire format."),
            ("TIME", "APPLIES", "The stable payload binds named nanosecond timings for MODEL, harness, SAT, native verification, record creation, reverification, and total execution."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The binding module serializes and replays one trial record but does not execute the benchmark denominator or compare its arms."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", APPLIES),
            _question("GRAPH", APPLIES),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-public-result-records",
        "DATA",
        (
            "experiments/verifier_guided_sat/PUBLIC_AUDIT.md",
            "experiments/verifier_guided_sat/PUBLIC_RESULT.md",
            "experiments/verifier_guided_sat/results/baseline.json.gz",
            "experiments/verifier_guided_sat/results/live-blocked.json",
        ),
        "Retained public audit, compressed baseline result, baseline report and fail-closed live-runtime blocker record.",
        "Public claims depend on preserving measured baseline evidence separately from the zero-trial blocked LM result and its explicit UNKNOWN hypotheses.",
        "These historical bytes are not a current rerun, live endpoint observation, model benchmark, solver-hardness proof, independent audit, publication authorization or release evidence.",
        (
            "MEASUREMENT",
            "POLICY",
        ),
        (
            ("BENCH", "APPLIES", "PUBLIC_RESULT.md and the retained blocked-result envelope make bounded claims about the benchmark denominator and outcomes, so BENCH obligations apply to their interpretation."),
            ("RECEIPT", "APPLIES", "The selected files are retained evidence records for baseline execution and a zero-trial blocker, so receipt obligations are necessary without pretending they have RECEIPT operand layout."),
            ("TIME", "APPLIES", "The public audit and result bind dated execution history and timing claims whose units, coordinate, and freshness affect interpretation."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", APPLIES),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", APPLIES),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-regression-harness",
        "HARNESS",
        (
            "experiments/verifier_guided_sat/tests/conftest.py",
            "experiments/verifier_guided_sat/tests/test_analysis.py",
            "experiments/verifier_guided_sat/tests/test_freeze.py",
            "experiments/verifier_guided_sat/tests/test_independent_validation.py",
            "experiments/verifier_guided_sat/tests/test_lm_boundary.py",
            "experiments/verifier_guided_sat/tests/test_manifests_and_audit.py",
            "experiments/verifier_guided_sat/tests/test_result_validator.py",
            "experiments/verifier_guided_sat/tests/test_route.py",
            "experiments/verifier_guided_sat/tests/test_verifiers.py",
            "experiments/verifier_guided_sat/tests/test_vstd_binding.py",
        ),
        "Adversarial benchmark classification, freeze, MODEL-boundary, route, solver, verifier, record and audit regression harness.",
        "Failure cases must demonstrate that mutations, malformed proposals, route-local UNSAT, missing MODEL runtime and false status promotion are rejected for the intended reasons.",
        "Tests use a fixture LM and bounded local dependencies; passing them is not a real MODEL completion, full adversarial coverage, endpoint or hardware observation, scientific replication, current retained-result replay or package conformance.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
            "SENSOR",
        ),
        (
            ("BENCH", "APPLIES", "The suite executes bounded Arm-A trials and recomputes benchmark classifications, aggregates, freeze state, and failure precedence against controlled fixtures."),
            ("GRAPH", "APPLIES", "The tests build current provenance graphs, mutate their bound artifacts and transformations, and require graph replay to reject the intended defects."),
            ("MODEL", "DOES_NOT_APPLY", "FixtureLm returns authored dictionaries or errors and no test contacts a live inference endpoint or supplies MODEL weights or identity evidence."),
            ("RECEIPT", "APPLIES", "Fresh trial records are constructed, mutated, independently replayed, and required to fail closed when their bound evidence changes."),
            ("TIME", "APPLIES", "The suite produces and checks fresh nanosecond timing records, including request failures, creation/reverification probes, and aggregate timing fields."),
            ("VERIFIER", "APPLIES", "Assertions exercise independent replay, native predicates, result validation, schema rejection, and mutation failures as executable verification checks."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", APPLIES),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", APPLIES),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", APPLIES),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", DOES_NOT_APPLY, "FixtureLm returns authored dictionaries or errors and no test contacts a live inference endpoint or supplies MODEL weights or identity evidence."),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-reserve-verifiers",
        "VERIFIER",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/reserve_verifiers.py",
        ),
        "Predeclared alternate stable-matching, graph-isomorphism and factorization verifier adapters.",
        "Reserve predicates need separate source and dependency boundaries so post-result selection or agreement cannot be mistaken for independent proof.",
        "Reserve agreement is corroboration only; it proves neither independence, external specification equivalence, primary-verifier soundness nor a benchmark result, and the selected functions have no hard process isolation.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The reserve adapters compute corroborating candidate verdicts but do not own benchmark data selection, arm execution, comparison, or aggregate classification."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The reserve adapters compute corroborating candidate verdicts but do not own benchmark data selection, arm execution, comparison, or aggregate classification."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-result-classification-policy",
        "POLICY",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/analysis.py",
        ),
        "Preregistered live-trial coverage, correctness, solver-work and end-to-end result classification.",
        "The benchmark verdict depends on closed denominator, duplicate, failure, work-comparison and threshold precedence that must remain separate from a caller-supplied status string.",
        "Classification over supplied trials does not authenticate them, repair missing telemetry, prove causality or convert blocked, rejected, route-UNSAT or MODEL-failure evidence into success.",
        (
            "MEASUREMENT",
        ),
        (
            ("BENCH", "APPLIES", "classify_result closes the expected arm/domain/instance denominator and computes the benchmark's bounded outcome from accepted trials and comparisons."),
            ("TIME", "APPLIES", "The classifier compares matched total_time_to_outcome_ns values and applies the preregistered end-to-end improvement threshold."),
            ("VERIFIER", "APPLIES", "The classifier rejects incomplete, duplicated, false-acceptance, unknown, or threshold-insufficient evidence before it can support the success classification."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", APPLIES),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-result-validator",
        "VERIFIER",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/result_validator.py",
        ),
        "Fail-closed schema, digest, replay, metric, freeze and classifier validation for blocked and completed result envelopes.",
        "A stored status is admissible only when its trial denominator, bound records, telemetry, aggregate and preregistered classification recompute from current selected evidence.",
        "Successful validation is bounded to the selected files and shared solver/native-verifier trust roots; it is not an independent audit, MODEL rerun, endpoint evidence, scientific replication or VSTD package conformance.",
        (
            "ACTUATOR",
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
            "SENSOR",
        ),
        (
            ("BENCH", "APPLIES", "validate_result enforces the benchmark result status, trial denominator, recomputed aggregate, false-acceptance, and blocked-runtime rules that govern admissibility."),
            ("RECEIPT", "APPLIES", "The validator replays every bound trial record and checks that its metrics, timings, token observations, and artifact manifest agree with retained evidence."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", APPLIES),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-route-compiler",
        "HARNESS",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/route.py",
        ),
        "Closed bounded finite-domain route validation, deterministic one-hot CNF compilation and model decoding.",
        "MODEL-proposed routes need strict field, size, constraint and decoder policy before they can reach the SAT backend or native verifier.",
        "Compilation does not solve the formula, establish domain completeness or global UNSAT, validate a decoded candidate, prove the encoding correct for untested routes or make the proposing MODEL safe.",
        (
            "POLICY",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "Route compilation is one bounded preprocessing stage and does not execute or aggregate a benchmark trial."),
            ("VERIFIER", "APPLIES", "compile_route rejects unknown keys, malformed domains, unsupported constraints, oversized formulas, and invalid decoder bindings before deterministic CNF emission."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "Route compilation is one bounded preprocessing stage and does not execute or aggregate a benchmark trial."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", APPLIES),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-sat-backend",
        "VERIFIER",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py",
        ),
        "Pinned CaDiCaL invocation, conflict-budget handling, SAT witness decoding and solver telemetry capture.",
        "SAT, route-UNSAT and resource-bounded UNKNOWN outcomes depend on exact engine configuration, formula, limits and observations rather than a generic success boolean.",
        "The in-process binding has no hostile sandbox or independent UNSAT certificate; route-local UNSAT is not domain UNSAT, telemetry is machine-local, and a decoded candidate requires separate native verification.",
        (
            "ACTUATOR",
            "CONTROLLER",
            "MEASUREMENT",
            "POLICY",
            "SENSOR",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "CadicalBackend solves one supplied compiled route and emits telemetry but does not select benchmark data, compare arms, or classify results."),
            ("TIME", "APPLIES", "The backend measures each solver invocation with perf_counter_ns and binds elapsed_ns to SAT, UNSAT, UNKNOWN, and error observations."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "CadicalBackend solves one supplied compiled route and emits telemetry but does not select benchmark data, compare arms, or classify results."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-study-governance",
        "POLICY",
        (
            "experiments/verifier_guided_sat/CLAIM_BOUNDARY.md",
            "experiments/verifier_guided_sat/PREREGISTRATION.md",
            "experiments/verifier_guided_sat/RESEARCH.md",
            "experiments/verifier_guided_sat/THREAT_MODEL.md",
        ),
        "Preregistered benchmark question, claim boundary, tool research, threat model and negative classifications.",
        "Held-out evaluation and performance claims require frozen precedence, failure handling, non-claims and change rules that cannot be recovered from result bytes alone.",
        "Declared governance does not show that the frozen rules were enforced for an unrecorded run, that a tool is sound, or that a live-model hypothesis was evaluated.",
        (
            "PROTOCOL",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The claim boundary, preregistration, research notes, and threat model govern a BENCH but neither run nor constitute the benchmark they constrain."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The claim boundary, preregistration, research notes, and threat model govern a BENCH but neither run nor constitute the benchmark they constrain."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-trial-harness",
        "HARNESS",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/harness.py",
        ),
        "Bounded Arm-A/B/C MODEL proposal, route compilation, SAT completion, native verification, evidence binding and independent replay harness.",
        "The harness composes distinct MODEL, verifier and solver surfaces under resource and one-request rules, so execution authority, missing evidence and failure stages must accumulate rather than collapse into one status.",
        "The in-process harness is not a security sandbox or MODEL confinement proof, creates no AGENT or BOT, has no real-world actuator or financial authority, and establishes only an exact accepted candidate when all bound checks succeed.",
        (
            "ACTUATOR",
            "CONTROLLER",
            "MEASUREMENT",
            "POLICY",
            "PROTOCOL",
            "SENSOR",
            "TRANSACTION",
        ),
        (
            ("BENCH", "APPLIES", "VerifierGuidedHarness executes Arm A, B, or C for one bound instance and produces the trial metrics consumed by the benchmark comparison."),
            ("GRAPH", "APPLIES", "Each completed trial asks build_record to bind its causal artifact stages into a provenance hypergraph and rejects graph-validation failures."),
            ("MODEL", "DOES_NOT_APPLY", "The harness accepts an LmBackend capability and records its observation but contains neither model weights nor an inference engine and does not establish model identity."),
            ("RECEIPT", "APPLIES", "The harness creates and revalidates a digest-bound experiment record for every success and failure path before returning the Trial."),
            ("TIME", "APPLIES", "The harness observes preparation, MODEL, solver, native-verifier, record-creation, reverification, and total-system durations with perf_counter_ns."),
            ("VERIFIER", "APPLIES", "The harness invokes the native predicate and two record validators and exposes validation disagreement as false_acceptance rather than silently accepting it."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", APPLIES),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", APPLIES),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", APPLIES),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", DOES_NOT_APPLY, "The harness accepts an LmBackend capability and records its observation but contains neither model weights nor an inference engine and does not establish model identity."),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", APPLIES),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", APPLIES),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", APPLIES),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-vendored-license-policy",
        "POLICY",
        (
            "experiments/verifier_guided_sat/vendor/algotune/LICENSE",
        ),
        "Retained upstream license terms for the exact vendored verifier source files.",
        "Vendored code needs a separate legal-policy owner so source execution evidence cannot substitute for the governing redistribution terms.",
        "License text does not establish provenance, compliance, authorship, endorsement, source identity, verifier soundness or permission for any unrelated artifact.",
        (),
        (),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", UNRESOLVED),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", UNRESOLVED),
        ),
    ),
    _record(
        "experiments",
        "vstd-vgsat-verifier-contract-protocol",
        "PROTOCOL",
        (
            "experiments/verifier_guided_sat/verifier_guided_sat/contracts.py",
        ),
        "Experiment-local verifier contract, native verdict, route verdict and observation records.",
        "Native-verifier invocation and evidence exchange need explicit result semantics, trust roots, bounds and canonical representation distinct from a VSTD wire receipt.",
        "Typed records execute nothing, establish no verifier soundness or authority and do not turn ERROR, UNKNOWN, rejection or route-local UNSAT into a domain verdict.",
        (
            "POLICY",
        ),
        (
            ("BENCH", "DOES_NOT_APPLY", "The dataclasses specify experiment-local interfaces and verdict vocabulary but perform no benchmark execution or comparison."),
            ("VERIFIER", "DOES_NOT_APPLY", "VerifierObjectContract and NativeVerdict are inert typed records; no predicate or replay mechanism executes in this module."),
        ),
        (
            _question("ACTOR", UNRESOLVED),
            _question("AGENT", UNRESOLVED),
            _question("ARCH", UNRESOLVED),
            _question("BENCH", DOES_NOT_APPLY, "The dataclasses specify experiment-local interfaces and verdict vocabulary but perform no benchmark execution or comparison."),
            _question("BOT", UNRESOLVED),
            _question("COLLECTIVE", UNRESOLVED),
            _question("DATA", UNRESOLVED),
            _question("ENV", UNRESOLVED),
            _question("EVENT", UNRESOLVED),
            _question("GRAPH", UNRESOLVED),
            _question("HARDWARE", UNRESOLVED),
            _question("HARNESS", UNRESOLVED),
            _question("HUMAN", UNRESOLVED),
            _question("HYPER", UNRESOLVED),
            _question("IDENTITY", UNRESOLVED),
            _question("MODEL", UNRESOLVED),
            _question("OWNER", UNRESOLVED),
            _question("RECEIPT", UNRESOLVED),
            _question("ROLE", UNRESOLVED),
            _question("SIM", UNRESOLVED),
            _question("SPACE", UNRESOLVED),
            _question("TIME", UNRESOLVED),
            _question("TOKEN", UNRESOLVED),
            _question("TRAIN", UNRESOLVED),
            _question("VERIFIER", DOES_NOT_APPLY, "VerifierObjectContract and NativeVerdict are inert typed records; no predicate or replay mechanism executes in this module."),
        ),
    ),
)


EXPERIMENTS_HARDWARE_PARTIAL_PROFILE = seal_profile(
    "verifier-experiments-hardware-original-kind-review",
    1,
    CLAIM_BOUNDARY,
    tuple(
        OriginalKindAssignment(
            object_id=row.object_id,
            expected_primary=row.expected_primary,
            expected_owned_paths=row.expected_owned_paths,
            expected_owned_path_set_digest=row.expected_owned_path_set_digest,
            scope_reason=row.scope_reason,
            decisions=tuple(
                OriginalKindDecision(question.kind, question.status, question.reason)
                for question in row.questions
                if question.status in {APPLIES, DOES_NOT_APPLY}
            ),
        )
        for row in EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS
        if any(
            question.status in {APPLIES, DOES_NOT_APPLY}
            for question in row.questions
        )
    ),
)


BEHAVIOR_OVERLAY = {
    'vstd-accelerator-profile-registry': {
        "helpers": ('src/verifier/hardware/canonical.py', 'src/verifier/hardware/models.py', 'src/verifier/hardware/accelerator_registry.json'),
        "digest": 'sha256:0b6b3b9461568e8b1c8c3cee9413c2ed681cedfacfb308a56e12b3fb032f4355',
        "file_count": 4,
        "applies": (
        ),
        "dne": (),
        "blocked": {},
        "identity_basis": "Inert finite profile catalog (registry.py: 'inert data catalog'; lookup representation only; catalog presence does not identify, possess, or qualify a device, source lines 4-5 of the audit basis); closure: the only effect is the packaged profile read (registry.py:69, 78-80), no subprocess, socket, device or write (registry.py:21-36, 43-64).",
        "auditor_closure": 'Closed surface: imports json, importlib.resources, pathlib, typing, canonical and models; the only external effect is the packaged profile read (registry.py:69, 78-80); no subprocess, socket, device, or write (registry.py:21-36, 43-64).',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes'),
    },
    'vstd-artifact-first-mechanism-study': {
        "helpers": (),
        "digest": 'sha256:fcaa46c87bdf063029fb306a78a35846f5630d178a94fa5334dacec010badf67',
        "file_count": 3,
        "applies": (
        ),
        "dne": ('HARNESS',),
        "blocked": {
            'HYPER': 'SYNONYM_HIT:composite',
            'SPACE': 'SYNONYM_HIT:address,coordinate,geometr',
        },
        "identity_basis": 'Non-normative Markdown and JSON study records; no imports, calls or execution (experiment.json; README.md; closure), so no tool, channel or transcript is executed.',
        "auditor_closure": 'Closed surface: Markdown and JSON records with no imports, calls or execution; the records state their own non-claims (experiment.json; README.md). ACTOR: distinct actors were not established (experiment.json:265); AGENT: workflow_events and interventions are empty (experiment.json:433-434); ROLE: authorization and role are not trust (note:42-44, 537); MODEL: declarative model JSON with no parameters (note:552-554).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-artifact-trace-protocol': {
        "helpers": ('src/verifier/hardware/validation.py', 'src/verifier/hardware/canonical.py', 'src/verifier/hardware/continuity.py', 'src/verifier/hardware/models.py'),
        "digest": 'sha256:270d50adac84bae4a776682531d397376278f85c703804b3d36220ca43ac459b',
        "file_count": 9,
        "applies": (
            ('VERIFIER', 'tracers.py:265-323 decide MATCH, MISMATCH or UNKNOWN; HMAC compare at 306; coordinate equality at 315', ('src/verifier/hardware/tracers.py:265-323',)),
        ),
        "dne": (),
        "blocked": {
            'ACTOR': 'SYNONYM_HIT:person',
            'AGENT': 'CALLBACK_INVOCATION:6',
            'BENCH': 'CLOSURE_MECHANISM_UNSTATED',
            'GRAPH': 'SYNONYM_HIT:node',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'CALLBACK_INVOCATION:6',
            'SPACE': 'SYNONYM_HIT:coordinate',
            'TRAIN': 'SYNONYM_HIT:fit',
        },
        "identity_basis": 'Entropy and carrier callback protocol with recorded trace observations (tracers.py); callbacks are submitted and invoked (consequence text), and the disclaimers at tracers.py:6-7 and 30-34 are non-claims only.',
        "auditor_closure": 'Refutations: tracers.py:6-7 and 30-34 disclaim actor or person identification; no timestamp, tenure or lease fields (110-120); coordinate is sorted digest tuples only (81-87); closed surface is stdlib plus package modules.',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/attestation.py:canonical:canonical_digest', 'src/verifier/hardware/continuity.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes', 'src/verifier/hardware/provider_evidence.py:canonical:canonical_digest', 'src/verifier/hardware/tracers.py:canonical:canonical_json_bytes', 'src/verifier/hardware/validation.py:canonical:canonical_digest'),
    },
    'vstd-authority-composition-verifier': {
        "helpers": ('src/verifier/interoperability/network.py',),
        "digest": 'sha256:c37f34dabca3e988b459c61a1e8d89ff3a10def7a4985bec4fbbd302f13309ed',
        "file_count": 3,
        "applies": (
            ('GRAPH', 'authority_composition.py:269-276, 353-386 and 292 declared member and composite graphs: vertices, edges, ordering and reachable closure checked', ('src/verifier/interoperability/authority_composition.py:353-386',)),
        ),
        "dne": ('ARCH', 'BOT', 'EVENT', 'HARNESS', 'HUMAN'),
        "blocked": {
            'BENCH': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'SYNONYM_HIT:custody',
            'TOKEN': 'SYNONYM_HIT:credential,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'Finite authority-state composition verifier; transitions carry an actor_scope string only and enumerate no bearer, control, delegation, held-object, observation, quorum, time, space or person fields (network.py:485-523); imports are stdlib plus network with no device call (authority_composition.py:12-23).',
        "auditor_closure": 'AUTHORITY_ACTOR_SCOPES is ANY_ACTOR (network.py:98); transitions carry an actor_scope string only (network.py:485-492), with no bearer, control, delegation or held-object fields; no observation, quorum, time, space or person fields (network.py:510-523; authority_composition.py:147); imports are stdlib plus network with no device call (authority_composition.py:12-23).',
        "effects": {'mapping_lookups': 104},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/authority_composition.py:network:canonical_bytes',),
    },
    'vstd-bounded-completeness-verifier': {
        "helpers": ('src/verifier/interoperability/source_grounding.py',),
        "digest": 'sha256:1a71e98186e477cd87194f18bc2ad2d0a3b53eecc4603275a9fd7db2686c96c8',
        "file_count": 2,
        "applies": (
            ('DATA', 'bounded_completeness.py:333-366, 442, 527-535 finite denominator with schema, sorted unique member census, and exact-byte and census-digest binding (partitions not represented)', ('src/verifier/interoperability/bounded_completeness.py:333-366',)),
            ('RECEIPT', 'bounded_completeness.py:137-164, 734-737, 918-925 canonical receipt binds declaration, denominator, observation digests and checker coordinate; recheck reproduces bytes', ('src/verifier/interoperability/bounded_completeness.py:137-164',)),
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BOT', 'EVENT', 'HARNESS', 'HUMAN', 'MODEL', 'OWNER', 'SIM', 'TOKEN', 'TRAIN'),
        "blocked": {
            'GRAPH': 'SYNONYM_HIT:node',
            'HYPER': 'BORDERLINE:all-members conjunction (702-706) may be read as an absorption rule',
            'SPACE': 'SYNONYM_HIT:coordinate',
            'TIME': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'Exact finite-denominator completeness verifier over a sorted member census; declarer_coordinate is opaque text never consulted by the decision (bounded_completeness.py:93, 97, 329); verdict is an all-members conjunction (702-706); no role, bearer, held-object or attribution fields (88-147); imports are source_grounding decoders and stdlib (14-21).',
        "auditor_closure": 'declarer_coordinate is opaque text (bounded_completeness.py:93, 97, 329) never consulted by the decision; no role, bearer, held-object or attribution fields (88-147); verdict is an all-members conjunction (702-706); GRAPH: member records have no edges (346-348); ENV: CheckerCoordinate only (123-133); imports are source_grounding decoders and stdlib (14-21).',
        "effects": {'mapping_lookups': 2},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/bounded_completeness.py:source_grounding:decode_source_grounding_declaration',),
    },
    'vstd-component-index-storage': {
        "helpers": ('src/verifier/interoperability/storage.py', 'src/verifier/interoperability/catalog.py'),
        "digest": 'sha256:04b39b77498b65b9fe8bdd05242559bec45da27ba328d92a2cd28fa58b7e15b1',
        "file_count": 3,
        "applies": (
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BOT', 'EVENT', 'GRAPH', 'HARNESS', 'HUMAN', 'HYPER', 'TIME', 'TOKEN'),
        "blocked": {
            'BENCH': 'CLOSURE_MECHANISM_UNSTATED',
            'COLLECTIVE': 'SYNONYM_HIT:group',
            'HARDWARE': 'CLOSURE_MECHANISM_UNSTATED',
            'MODEL': 'CLOSURE_MECHANISM_UNSTATED',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'component_index.py: Bounded local component index: unsigned static records, search is a filter (336-357), execution_performed is False (303, 378), dependencies are not carried (112-121), records have no edges (112-121, 242), publisher is unchecked text (117, 124-125); closure: no control, delegation, bearer, occupancy, trajectory, loop, step, optimizer, tools, holding, living person, quorum or time.',
        "auditor_closure": 'publisher is unchecked text (component_index.py:117, 124-125); no control, delegation, bearer or occupancy fields; no trajectory, loop, step, optimizer, tools, holding, living person, quorum or time; search is a filter (336-357), and zero matches are not absence (372-379); execution_performed is False (303, 378); dependencies are not carried (112-121); records have no edges (112-121, 242); file access only at 430-476.',
        "effects": {'mapping_lookups': 65},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-experiment-catalog-records': {
        "helpers": (),
        "digest": 'sha256:b79401627ed5958ad142ed13937cc9d734eb1710b7e5f0a505c5098a0f23eb39',
        "file_count": 2,
        "applies": (
        ),
        "dne": ('AGENT', 'BENCH', 'COLLECTIVE', 'GRAPH', 'HARNESS', 'HUMAN', 'HYPER', 'IDENTITY', 'MODEL', 'OWNER', 'ROLE', 'SIM', 'TOKEN', 'TRAIN'),
        "blocked": {
            'SPACE': 'SYNONYM_HIT:coordinate',
        },
        "identity_basis": 'Generated Markdown navigation table (INDEX.md, README.md): no code, imports, calls or timestamps; INDEX.md:5-7 and 20-22 disclaim verdict and receipt status; the experiments it lists are referents, not this table.',
        "auditor_closure": 'Closed surface: generated table and guidance, with no code, imports, calls or timestamps. INDEX.md:5-7 and 20-22 disclaim verdict and receipt status. VERIFIER: checking is done by scripts/build_experiment_index.py, not by this table. Documented effects, not executed: the regeneration command (INDEX.md:9-12) rewrites INDEX.md without --check (build_experiment_index.py:116).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-generic-accelerator-evidence-sensor': {
        "helpers": ('src/verifier/hardware/registry.py', 'src/verifier/hardware/canonical.py', 'src/verifier/hardware/models.py', 'src/verifier/hardware/accelerator_registry.json'),
        "digest": 'sha256:8095ce4325e6f8f107ce268a6fc008499b7e5a358a6361151ac6e562c877988e',
        "file_count": 7,
        "applies": (
            ('HARDWARE', 'generic.py:116-205 builds device descriptors with physical identities and partitions carrying capacity_fraction_ppm and ceiling (generic.py:158, 183-185)', ('src/verifier/hardware/adapters/generic.py:116-205', 'src/verifier/hardware/adapters/generic.py:158-158')),
        ),
        "dne": (),
        "blocked": {
            'ACTOR': 'SYNONYM_HIT:user',
            'AGENT': 'CALLBACK_INVOCATION:1',
            'BENCH': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'CALLBACK_INVOCATION:1',
            'SPACE': 'SYNONYM_HIT:region',
            'TOKEN': 'SYNONYM_HIT:hmac,nonce,signature',
        },
        "identity_basis": 'Observation normalization adapters (generic.py, intel.py, base.py); adapters execute no tool (base.py:70-79 return empty tuples); the only effects are a fixture read (generic.py:39) and a builtin registry resource read; no state generation (141-228).',
        "auditor_closure": 'Closed surface: stdlib plus package modules; the only effects are the fixture read (generic.py:39) and the builtin registry resource read; adapters execute no tool (base.py:70-79 return empty tuples); SPACE has no migration semantics (generic.py:141-228).',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/adapters/generic.py:canonical:canonical_digest', 'src/verifier/hardware/adapters/generic.py:canonical:canonical_json_bytes', 'src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes'),
    },
    'vstd-geometry-consistency-verifier': {
        "helpers": (),
        "digest": 'sha256:2c94395a7a884b686c7a85b873299a6d224b4daafc2287f01083797a57f289b4',
        "file_count": 6,
        "applies": (
            ('GRAPH', 'geometry_conflicts.py:89-95, 224-284, 495-509 identities, dependencies and cyclic structures', ('src/verifier/interoperability/geometry_conflicts.py:224-284',)),
        ),
        "dne": (),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'BENCH': 'CLOSURE_TEXT_NONSUBSTANTIVE:closure is a generator reference, not a mechanism statement',
            'BOT': 'PROCESS_LAUNCH:5',
            'COLLECTIVE': 'SYNONYM_HIT:group',
            'EVENT': 'CLOSURE_TEXT_NONSUBSTANTIVE:closure is a generator reference, not a mechanism statement',
            'HARDWARE': 'KEYWORD_HIT:4',
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'SYNONYM_HIT:ceiling',
            'OWNER': 'CLOSURE_TEXT_NONSUBSTANTIVE:closure is a generator reference, not a mechanism statement',
            'SIM': 'SYNONYM_HIT:sandbox',
            'TOKEN': 'SYNONYM_HIT:credential,token',
            'TRAIN': 'CLOSURE_TEXT_NONSUBSTANTIVE:closure is a generator reference, not a mechanism statement',
        },
        "identity_basis": 'Finite geometry-constraint and conflict verifier (geometry_conflicts.py, geometry_constraints.py); the recorded closure text is a generator reference, not a mechanism statement.',
        "auditor_closure": "Refutation is produced mechanically by the generator (keyword scan over the object's owned and declared evidence files).",
        "effects": {'mapping_lookups': 11},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-github-verdict-neutrality-study-record': {
        "helpers": ('src/verifier/experimental_workflow/github.py',),
        "digest": 'sha256:671d224dd3e8fec696512f7ac503592c529020828576011e495bb06f69202d59',
        "file_count": 2,
        "applies": (
            ('BENCH', 'experiment.json:14-19, 31-39 five specimen events, budget 5 of 5, a falsifiable hypothesis, and an embedded NONE oracle', ('experiments/github_verdict_neutrality/experiment.json:31-39',)),
            ('EVENT', 'experiment.json:101-187 each event binds recorded_at (time), a source coordinate, native_state (action) and details (payload); space is a platform coordinate, not a physical location', ('experiments/github_verdict_neutrality/experiment.json:101-187',)),
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BOT', 'COLLECTIVE', 'HUMAN', 'IDENTITY', 'MODEL', 'OWNER', 'ROLE', 'SIM', 'TOKEN', 'TRAIN'),
        "blocked": {
            'GRAPH': 'BORDERLINE:shared head_sha relation among events (closure text) is not an explicit edge set',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'SYNONYM_HIT:coordinate',
        },
        "identity_basis": 'Checked-in JSON study record of normalized platform events; the file contains no actor, author, sender, login, user, owner, member, token or model keys (scanned); interventions are empty (188); github.py:77 hard-codes verification_effect NONE; it states it is a checked-in specimen, not a live observation (80-81).',
        "auditor_closure": 'JSON data; github.py:77 hard-codes verification_effect NONE; the record references github:example/verifier-integration with placeholder SHAs (108-187); it states it is a checked-in specimen, not a live observation (80-81). ACTOR: no author fields (121-187); AGENT: interventions empty (188); GRAPH: no explicit edges, only a shared head_sha; RECEIPT is source-declared APPLIES and not changed here. Surprise: the record says the public repository is hosted on GitHub (48) while its events reference an example repository.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-global-cycle-verifier': {
        "helpers": ('src/verifier/interoperability/relation_boundary.py', 'src/verifier/interoperability/source_grounding.py'),
        "digest": 'sha256:5c481080c637e82963e69f8f7de9baa06ef1fcaeb3325a7c7cc4fbc2863991df',
        "file_count": 4,
        "applies": (
            ('GRAPH', 'global_cycle_assessment.py:495-562 strongly connected components over proposition vertices and support edges; 565-633 constraint loops', ('src/verifier/interoperability/global_cycle_assessment.py:495-562',)),
            ('RECEIPT', 'global_cycle_assessment.py:791-804, 917-926 checker coordinate, limits, residuals and bound digests; replay at 1085-1099', ('src/verifier/interoperability/global_cycle_assessment.py:917-926',)),
            ('TIME', 'global_cycle_assessment.py:480-491 clock, unit and offset; 664 equation time(target)=time(source)+offset; 676-730 per-clock weighted sets; 726 backward-time list', ('src/verifier/interoperability/global_cycle_assessment.py:480-491',)),
        ),
        "dne": ('AGENT', 'HUMAN'),
        "blocked": {
            'ACTOR': 'KEYWORD_HIT:4',
            'ARCH': 'KEYWORD_HIT:33',
            'COLLECTIVE': 'KEYWORD_HIT:16',
            'EVENT': 'KEYWORD_HIT:5',
            'HYPER': 'KEYWORD_HIT:7',
            'OWNER': 'KEYWORD_HIT:7',
            'SIM': 'KEYWORD_HIT:8',
            'SPACE': 'KEYWORD_HIT:68',
            'TOKEN': 'SYNONYM_HIT:nonce,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'global_cycle_assessment.py: Finite global-graph cycle verifier (union-find over digest-indexed proposition endpoints, 565-673); no principal, membership, role or bearer fields (452-466, 716-723); ISSUER_IDENTITY_NOT_ESTABLISHED (58) is not used as the basis; no generative step.',
        "auditor_closure": 'no principal, membership, role or bearer fields (452-466, 716-723); ISSUER_IDENTITY_NOT_ESTABLISHED (58); no layers or tensor shapes; single declaration, with no problem set or scoring; materials are digest-indexed with no dataset schema or partitions (197, 226-235); endpoints are artifact digest plus proposition identifier (1016-1023); causation explicitly not established (11-13, 53); union-find (565-673) with no generative step.',
        "effects": {'mapping_lookups': 3},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/relation_boundary.py:source_grounding:canonical_bytes',),
    },
    'vstd-graph-topology-verifier': {
        "helpers": ('src/verifier/data/models.py',),
        "digest": 'sha256:1bfe5a6103a3dc9f072d694cc2b1571d86752b2f38331c5e81b03b2780e71f9f',
        "file_count": 3,
        "applies": (
            ('GRAPH', 'graph_topology.py:367-386, 546-549 directed hypergraph projection: vertices, input-to-output edge witnesses, ordering, lineage roles and component closure', ('src/verifier/interoperability/graph_topology.py:367-386',)),
            ('TIME', 'graph_topology.py:226-259, 427-479 per-clock integer offsets with unit and origin; potentials and conflicts; no inter-clock conversion (476)', ('src/verifier/interoperability/graph_topology.py:226-259',)),
        ),
        "dne": (),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'ARCH': 'KEYWORD_HIT:1',
            'BOT': 'PROCESS_LAUNCH:5',
            'COLLECTIVE': 'KEYWORD_HIT:85',
            'EVENT': 'KEYWORD_HIT:254',
            'HARNESS': 'KEYWORD_HIT:40',
            'HUMAN': 'SYNONYM_HIT:human,individual',
            'SIM': 'SYNONYM_HIT:sandbox,transition',
            'SPACE': 'SYNONYM_HIT:address,coordinate,location,network',
        },
        "identity_basis": 'Selected topology and source-hash measurement verifier; every claimed kind is blocked by a mechanical gate (transitive closure reaches a process launch and synonym or keyword hits outside the pinned one-hop set).',
        "auditor_closure": 'contributors and rights are existence-checked references only (data/models.py:384-389); no control, quorum, bearer, living-person or holding semantics; storage_uris (models.py:144) and execution_environment (202, 225) are never read; parameters and transformation_type are never interpreted (301-302); no state stepping (399-420, 441-458); findings are output only (530); no suite or scoring.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
        "closure_digest": 'sha256:9fc69b86bb5a597e3799cafb81428d0de042a630eec99cebf8bd6a857e7f136f',
        "closure_file_count": 18,
        "closure_hit_disposition": "Agent-reviewed 2026-10-16 at the current dirty coordinate of policy.py and graph_topology.py. The transitive closure is pinned because the one-hop digest does not cover it. COLLECTIVE 64->85 is +19 'member' and +2 'members' in data/policy.py: per-decision member facts (subject sets, member_values, decision-evidence docstrings), with no group, quorum or vote semantics. graph_topology.py contributes 0 COLLECTIVE hits. The cell stays blocked, not retained; no retained DNE exists for this object. GRAPH 454->460 (graph_topology.py MAX_GRAPH_* limit keys) and VERIFIER 270->274 (policy.py 'verdict') feed no blocked or retained gate for this object: GRAPH is applied and VERIFIER is unclaimed.",
    },
    'vstd-hardware-accounting-continuity-ledger': {
        "helpers": ('src/verifier/hardware/canonical.py', 'src/verifier/hardware/models.py'),
        "digest": 'sha256:3fbaf8ef31c934201aeb81e717a773e51ce0b820aa2f8ec1b79891d4ed213f24',
        "file_count": 3,
        "applies": (
            ('TIME', 'continuity.py:159-164, 193-204, 222-241 enforce epoch and sequence ordering, timezone presence (198-199) and rollback checks (203, 240)', ('src/verifier/hardware/continuity.py:159-164',)),
            ('VERIFIER', 'continuity.py:151-357 perform replay and fork detection (180-186), root recomputation (245-257), and PASS, FAIL or UNKNOWN decisions (344-349)', ('src/verifier/hardware/continuity.py:151-357',)),
        ),
        "dne": ('HYPER', 'SPACE'),
        "blocked": {
            'ACTOR': 'CALLBACK_INVOCATION:3',
            'AGENT': 'CALLBACK_INVOCATION:3',
            'BENCH': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'CALLBACK_INVOCATION:3',
            'TOKEN': 'SYNONYM_HIT:hmac,nonce,signature',
            'TRAIN': 'SYNONYM_HIT:fit',
        },
        "identity_basis": 'Ordered accounting ledger with fork, reset and continuity rules; stdlib only; no capacity or topology fields (continuity.py:95-135); SignatureEnvelope holds key_id and signature only (74-81); next_rolling_root computes digests without generative stepping (46-71).',
        "auditor_closure": 'Closed surface: stdlib only; no capacity or topology fields (continuity.py:95-135); SignatureEnvelope holds key_id and signature only (74-81); ENV carries boot_id only (36-41); next_rolling_root computes digests without generative stepping (46-71).',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/continuity.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes'),
    },
    'vstd-hardware-attestation-verifier': {
        "helpers": ('src/verifier/hardware/continuity.py', 'src/verifier/hardware/canonical.py', 'src/verifier/hardware/models.py'),
        "digest": 'sha256:bd18d61cedbd0231126abcec92dcfba409bb3b4b56d6033d7735f8c39acf9044',
        "file_count": 4,
        "applies": (
        ),
        "dne": ('ROLE',),
        "blocked": {
            'ACTOR': 'CALLBACK_INVOCATION:4',
            'AGENT': 'CALLBACK_INVOCATION:4',
            'BENCH': 'CLOSURE_MECHANISM_UNSTATED',
            'GRAPH': 'SYNONYM_HIT:node',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'CALLBACK_INVOCATION:4',
            'SPACE': 'CLOSURE_MECHANISM_UNSTATED',
            'TOKEN': 'SYNONYM_HIT:hmac,nonce,signature',
            'TRAIN': 'SYNONYM_HIT:fit',
        },
        "identity_basis": 'attestation.py: Challenge, key, signature and attestation-policy verifier; IDENTITY has no role or occupancy fields (31-44); TOKEN is a signature envelope with no tenure or lease (65-66); closed surface is stdlib plus package modules.',
        "auditor_closure": 'Refutations: attestation.py:7-8 and 61-62 state that distinct producer and checker actors are not established; IDENTITY has no role or occupancy fields (31-44); TOKEN is a signature envelope only, with no tenure or lease (65-66); closed surface is stdlib plus package modules.',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/attestation.py:canonical:canonical_digest', 'src/verifier/hardware/continuity.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes'),
    },
    'vstd-hardware-claim-conformance-policy': {
        "helpers": ('src/verifier/hardware/continuity.py', 'src/verifier/hardware/models.py'),
        "digest": 'sha256:0472a849dea2f125baed39eceb3f00962294c979794fffddc4e26c98aa40d921',
        "file_count": 5,
        "applies": (
            ('VERIFIER', 'claims.py:115-186 and conformance.py:69-120 compute capability closure (conformance 76-85), subset checks (claims 139; conformance 86), and PASS, FAIL, UNKNOWN or UNSUPPORTED outcomes', ('src/verifier/hardware/claims.py:115-186', 'src/verifier/hardware/conformance.py:69-120')),
        ),
        "dne": ('BENCH', 'HUMAN', 'OWNER', 'ROLE', 'SPACE'),
        "blocked": {
            'ACTOR': 'CALLBACK_INVOCATION:3',
            'AGENT': 'CALLBACK_INVOCATION:3',
            'SIM': 'CALLBACK_INVOCATION:3',
            'TOKEN': 'SYNONYM_HIT:hmac,nonce,signature',
            'TRAIN': 'SYNONYM_HIT:fit',
        },
        "identity_basis": 'Claim-implication and conformance decision rules; inputs are evidence sources, declarations and continuity status only (claims.py:104-111); FLEET is a boolean flag with no roles, quorum or layout (claims.py:112, 129-130); BENCH has no budgets or coverage (conformance.py:24-48); closed surface stdlib plus continuity and models.',
        "auditor_closure": 'Inputs are evidence sources, declarations and continuity status only (claims.py:104-111); FLEET is a boolean flag (claims.py:112, 129-130), with no roles, quorum or layout; BENCH has no budgets or coverage (conformance.py:24-48); closed surface is stdlib plus continuity and models. GRAPH is not claimed: CAPABILITY_IMPLICATIONS (claims.py:25-47) is rule data whose closure, not the graph, is the subject.',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/continuity.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes'),
    },
    'vstd-hardware-evidence-records': {
        "helpers": (),
        "digest": 'sha256:7460bc4942820912cefe41d7f8875cbdbf131c16e44b16470339852547cc7607',
        "file_count": 3,
        "applies": (
            ('ENV', 'models.py:421-434 WorkloadIdentity holds compiler, accelerator runtime and driver strings, with environment and library digests', ('src/verifier/hardware/models.py:421-434',)),
            ('EVENT', 'models.py:546-566 timestamp (555), event_type (549), device and partition scope (550-551), payload digest (556)', ('src/verifier/hardware/models.py:546-566',)),
            ('HARDWARE', 'models.py:246-320 device identities, capacity_fraction_ppm (268, 284), partition allocation (278-290) and topology', ('src/verifier/hardware/models.py:246-320',)),
            ('TIME', 'models.py:553-554, 562-563, 669-670 epoch and sequence coordinates with range ordering and interval fields', ('src/verifier/hardware/models.py:553-554',)),
        ),
        "dne": ('BENCH', 'HUMAN', 'ROLE'),
        "blocked": {
            'AGENT': 'CALLBACK_INVOCATION:1',
            'SIM': 'CALLBACK_INVOCATION:1',
            'TOKEN': 'SYNONYM_HIT:nonce,signature',
            'TRAIN': 'SYNONYM_HIT:fit',
        },
        "identity_basis": 'Canonical hardware record definitions (models.py, canonical.py, schema.py); models.py is enumerated field by field with no person, decision-maker, trajectory, benchmark, loop, quorum, role or permission field; FleetMember is membership only (646-653).',
        "auditor_closure": 'models.py is enumerated field by field: no person, decision-maker, trajectory, layer, benchmark, loop, quorum, role or permission field; FleetMember (models.py:646-653) is membership only; IDENTITY binds a device to serial or certificate digests only (246-275); DATA (429) and MODEL (427) are digests; TOKEN has key_id, nonce and expiry only (323-331, 356-361).',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes'),
    },
    'vstd-hardware-provenance-graph-attachment': {
        "helpers": ('src/verifier/hardware/validation.py', 'src/verifier/hardware/provider_evidence.py', 'src/verifier/hardware/continuity.py', 'src/verifier/hardware/canonical.py', 'src/verifier/hardware/models.py', 'src/verifier/data/models.py'),
        "digest": 'sha256:d3e73443d5e978c4eb34e71c9c2b19573f771657abe7be61d01c9045717555c7',
        "file_count": 10,
        "applies": (
            ('ENV', 'provenance.py:121-124, 330-334 software_provenance and workload environment (environment_digest, compiler, driver) with logical resources', ('src/verifier/hardware/provenance.py:330-334',)),
            ('GRAPH', 'provenance.py:56-67, 557-566 build and validate the hypergraph (vertices, hyperedges, structure, acyclicity)', ('src/verifier/hardware/provenance.py:56-67',)),
            ('HARDWARE', 'provenance.py:158-194, 263-295, 316-318, 331-334 device identity and topology nodes; execution bound to topology and logical devices (capacity not constructed)', ('src/verifier/hardware/provenance.py:158-194',)),
            ('RECEIPT', 'provenance.py:487-538 build a hardware-receipt node with digest (493) and a binding hyperedge from identity, measurement, execution, accounting, continuity and provider inputs (509-527)', ('src/verifier/hardware/provenance.py:487-538',)),
        ),
        "dne": ('BENCH',),
        "blocked": {
            'AGENT': 'CALLBACK_INVOCATION:5',
            'HUMAN': 'SYNONYM_HIT:individual',
            'SIM': 'CALLBACK_INVOCATION:5',
            'SPACE': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'provenance.py: Provenance-graph attachment mutation; lines 121-566 hold no decision maker, trajectory, layer, benchmark, loop, membership, quorum, role or training state (closure).',
        "auditor_closure": 'Lines 121-566 hold no decision maker, trajectory, layers, benchmark, loop, membership, quorum, role or training state; HUMAN has no person field; IDENTITY is descriptor_id only (provenance.py:173); DATA is referenced by digest, not as the represented subject (129-146); MODEL commitments pass through as digests (330); TOKEN provider signature is consumed only for verification (435-458); TIME is stored as opaque strings with no ordering code (186, 291, 382, 531). Hazard: host-runtime sources are labelled CRYPTOGRAPHICALLY_BOUND when any PASS claim cites them (provenance.py:138-145).',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/attestation.py:canonical:canonical_digest', 'src/verifier/hardware/continuity.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes', 'src/verifier/hardware/provenance.py:canonical:canonical_digest', 'src/verifier/hardware/provider_evidence.py:canonical:canonical_digest', 'src/verifier/hardware/validation.py:canonical:canonical_digest'),
    },
    'vstd-hardware-public-api': {
        "helpers": ('src/verifier/hardware/adapters/nvidia.py', 'src/verifier/hardware/adapters/amd.py', 'src/verifier/hardware/emulator.py', 'src/verifier/hardware/anchors.py'),
        "digest": 'sha256:7d4d81a54353f92871cb627df0c0710c77092b289b701a2ad5b0e07f396bdc3b',
        "file_count": 21,
        "applies": (
        ),
        "dne": (),
        "blocked": {
            'ACTOR': 'STALE_SOURCE',
            'AGENT': 'STALE_SOURCE',
            'BENCH': 'STALE_SOURCE',
            'GRAPH': 'STALE_SOURCE',
            'HYPER': 'STALE_SOURCE',
            'OWNER': 'STALE_SOURCE',
            'SPACE': 'STALE_SOURCE',
            'TRAIN': 'STALE_SOURCE',
        },
        "identity_basis": 'Public hardware namespace and adapter export surface; the pinned overlay digest no longer matches current bytes (STALE_SOURCE), and the effects differ from the pinned scan. Not repinned in this pass; every claim is blocked.',
        "auditor_closure": 'Own code is import and __all__ statements only (hardware/__init__.py:5-104; adapters/__init__.py:5-30). Effects reachable through the re-exports and read by their owners are driver-CLI probes (nvidia.py:41-61; amd.py:76-95) and an append-mode anchor write (emulator.py:16 -> anchors.py:141). None of these is the criterion for the kinds excluded here.',
        "effects": {'live_device_literals': 10, 'mapping_lookups': 1, 'unbounded_subprocess': 2},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/adapters/__init__.py:provider:normalize_provider_evidence', 'src/verifier/hardware/adapters/amd.py:base:normalize_opaque_vendor_evidence', 'src/verifier/hardware/adapters/generic.py:canonical:canonical_digest', 'src/verifier/hardware/adapters/generic.py:canonical:canonical_json_bytes', 'src/verifier/hardware/adapters/nvidia.py:base:normalize_opaque_vendor_evidence', 'src/verifier/hardware/adapters/provider.py:canonical:canonical_digest', 'src/verifier/hardware/anchors.py:canonical:canonical_json_bytes', 'src/verifier/hardware/attestation.py:canonical:canonical_digest', 'src/verifier/hardware/continuity.py:canonical:canonical_digest', 'src/verifier/hardware/emulator.py:canonical:canonical_digest', 'src/verifier/hardware/emulator.py:canonical:canonical_json_bytes', 'src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes', 'src/verifier/hardware/tracers.py:canonical:canonical_json_bytes', 'src/verifier/hardware/validation.py:canonical:canonical_digest'),
    },
    'vstd-hardware-receipt-validator': {
        "helpers": ('src/verifier/hardware/attestation.py', 'src/verifier/hardware/continuity.py', 'src/verifier/hardware/claims.py', 'src/verifier/hardware/fleet.py', 'src/verifier/hardware/provider_evidence.py', 'src/verifier/hardware/canonical.py', 'src/verifier/hardware/models.py'),
        "digest": 'sha256:083be6283a51495d20ed157db29aa1e6062a47c8f938b7084d69ed777daa5f02',
        "file_count": 8,
        "applies": (
        ),
        "dne": ('BENCH', 'OWNER', 'ROLE'),
        "blocked": {
            'ACTOR': 'CALLBACK_INVOCATION:5',
            'AGENT': 'CALLBACK_INVOCATION:5',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'CALLBACK_INVOCATION:5',
            'TRAIN': 'SYNONYM_HIT:fit',
        },
        "identity_basis": 'Bounded policy validation of supplied receipts; validation.py and its helpers contain no principal, trajectory, layer, benchmark, loop, quorum or role logic (closure); OWNER is never read (318-333).',
        "auditor_closure": 'validation.py and its helpers (attestation.py, continuity.py, claims.py, fleet.py, provider_evidence.py) contain no principal, trajectory, layer, benchmark, loop, quorum or role logic; fleet.py:45-66 is a set difference; DATA and MODEL are presence tests only (validation.py:321-326, 324); OWNER is never read (318-333).',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/attestation.py:canonical:canonical_digest', 'src/verifier/hardware/continuity.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes', 'src/verifier/hardware/provider_evidence.py:canonical:canonical_digest', 'src/verifier/hardware/validation.py:canonical:canonical_digest'),
    },
    'vstd-interoperability-component-catalog': {
        "helpers": (),
        "digest": 'sha256:6befa3d85b4e07cf8bd33b2a0de0eda4ee6cebb4cd8c86e019952c8671f77c76',
        "file_count": 2,
        "applies": (
        ),
        "dne": ('AGENT', 'HUMAN'),
        "blocked": {
            'ARCH': 'SYNONYM_HIT:shape',
            'TOKEN': 'SYNONYM_HIT:nonce,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'Component metadata catalog; stdlib imports and in-memory construction only (catalog.py:96-138); catalog entries do not import, fetch, install or execute a component.',
        "auditor_closure": 'Stdlib imports and in-memory construction only; GRAPH: no inter-component edges (catalog.py:96-138; supported_relations are labels, 125); RECEIPT: canonical_digest (437-438) binds descriptor bytes only.',
        "effects": {'mapping_lookups': 31},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-interoperability-public-api': {
        "helpers": (),
        "digest": 'sha256:43c84c7bae1f3d3434ad0b26aa65ef68f6eb094aeea9e93514390006c30a1d4a',
        "file_count": 7,
        "applies": (
        ),
        "dne": ('AGENT', 'HUMAN'),
        "blocked": {
            'TOKEN': 'SYNONYM_HIT:nonce,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'Export-only namespace; __init__.py holds only import and __all__ statements (lines 12-115); re-exported bodies are classified by their owners.',
        "auditor_closure": '__init__.py holds only import and __all__ statements (lines 12-115); re-exported bodies are classified by their owners. Re-exported save_component_package (65-66) is a writer owned by storage.py, not by this file.',
        "effects": {'mapping_lookups': 49},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-interoperability-validation-planning-policy': {
        "helpers": ('src/verifier/core/geometry.py', 'src/verifier/interoperability/storage.py', 'src/verifier/interoperability/catalog.py', 'src/verifier/interoperability/network.py'),
        "digest": 'sha256:d59d6b50bb3a74f386f53602dae10ad469023327fb7cde9904c693b5a96a0d76',
        "file_count": 7,
        "applies": (
            ('VERIFIER', 'control_surface.py:376-670, 968-1093 and execution_readiness.py:564-812 deterministic checker with exact digest identity, decision procedure and replay', ('src/verifier/interoperability/control_surface.py:376-670',)),
        ),
        "dne": ('AGENT', 'BENCH', 'HARNESS', 'HUMAN'),
        "blocked": {
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HARDWARE': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'SYNONYM_HIT:composite',
            'OWNER': 'SYNONYM_HIT:custody',
            'TOKEN': 'SYNONYM_HIT:credential,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'Validation-planning and execution-readiness policy; execution_performed and plan_only are fixed False (control_surface.py:686-687, 759-760; execution_readiness.py:409); authorization_granted_by_module is False (410); no loop, actor, person, bearer or token (closure).',
        "auditor_closure": 'Imports hashlib, json, dataclasses, enum, typing, core.geometry and the local catalog, storage and control_surface modules; no loop, actor, person, bearer, token, trained parameter, tensor or quorum; authorization is caller-supplied (execution_readiness.py:297-338, 336) and authorization_granted_by_module is False (410); execution_performed and plan_only are fixed False (control_surface.py:686-687, 759-760; execution_readiness.py:409); availability and lifecycle are strings (control_surface.py:852-858); ARCH layers are verification orders only (499-503); BENCH is a single plan; HYPER uses flat matching (873-886).',
        "effects": {'mapping_lookups': 153},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-proposition-transfer-verifier': {
        "helpers": ('src/verifier/interoperability/network.py',),
        "digest": 'sha256:d0fa92545a61f556b5cfc963d46fde59f25d694daffbd3a35de7f74d34a9261e',
        "file_count": 3,
        "applies": (
            ('DATA', 'proposition_transfer.py:220, 231-240, 258-261 finite-set artifact with schema, items, exact digest and census lineage (partitions absent)', ('src/verifier/interoperability/proposition_transfer.py:231-240',)),
            ('RECEIPT', 'proposition_transfer.py:357-364, 367-376 canonical receipt binds declaration digest, rule profile digest and assessment; recheck by byte-exact replay', ('src/verifier/interoperability/proposition_transfer.py:357-364',)),
        ),
        "dne": ('BENCH', 'BOT', 'EVENT', 'HARNESS'),
        "blocked": {
            'ARCH': 'SYNONYM_HIT:encoder',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'SYNONYM_HIT:composite',
            'OWNER': 'SYNONYM_HIT:custody',
            'TOKEN': 'SYNONYM_HIT:credential,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'proposition_transfer.py: Finite proposition-transfer verifier over one declaration (267-269); actor_scope is opaque text compared only for equality (155, 291); no layer, loop, quorum, time, space, dependency, config or resource fields (47-63, closure).',
        "auditor_closure": 'actor_scope is opaque text compared only for equality (proposition_transfer.py:155, 291); authority_admissibility is fixed NOT_ESTABLISHED (319, 339); premises form a digest-sorted set with no edges (177-181); parameters are opaque (150-151, 251); a single declaration is evaluated (267-269); no layer, loop, quorum, time or space fields; no dependency, config or resource fields (47-63).',
        "effects": {'mapping_lookups': 105},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/proposition_transfer.py:network:canonical_bytes',),
    },
    'vstd-provider-control-plane-evidence-protocol': {
        "helpers": ('src/verifier/hardware/canonical.py', 'src/verifier/hardware/continuity.py', 'src/verifier/hardware/models.py', 'src/verifier/hardware/adapters/base.py'),
        "digest": 'sha256:a7d51417bda06aee6b21d2b8d39d6149c20b0fa872003b32dc4e95ff6049766b',
        "file_count": 7,
        "applies": (
            ('VERIFIER', 'provider.py:85-95 and provider_evidence.py:32-55 recompute the canonical digest (provider 78; evidence 40), compare HMAC (provider 92-95; evidence 53), and return VERIFIED, FAILED or NOT_VERIFIED', ('src/verifier/hardware/adapters/provider.py:85-95', 'src/verifier/hardware/provider_evidence.py:32-55')),
        ),
        "dne": (),
        "blocked": {
            'ACTOR': 'CALLBACK_INVOCATION:4',
            'AGENT': 'CALLBACK_INVOCATION:4',
            'BENCH': 'CLOSURE_MECHANISM_UNSTATED',
            'GRAPH': 'SYNONYM_HIT:node',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'CALLBACK_INVOCATION:4',
            'SPACE': 'CLOSURE_MECHANISM_UNSTATED',
            'TOKEN': 'SYNONYM_HIT:hmac,nonce,signature',
            'TRAIN': 'SYNONYM_HIT:fit',
        },
        "identity_basis": 'Provider evidence exchange protocol; ACTOR has no decision-class or delegation fields (provider.py:46-57); TOKEN carries key_id and signature only (79-84); closed surface stdlib plus package modules.',
        "auditor_closure": 'ACTOR: no decision-class or delegation fields (provider.py:46-57); TOKEN: key_id and signature only, with no tenure or lease (provider.py:79-84); DATA: the claims dictionary is opaque (provider.py:72-73, 117); closed surface is stdlib plus package modules.',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/hardware/adapters/provider.py:canonical:canonical_digest', 'src/verifier/hardware/continuity.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_digest', 'src/verifier/hardware/models.py:canonical:canonical_json_bytes', 'src/verifier/hardware/provider_evidence.py:canonical:canonical_digest'),
    },
    'vstd-relation-boundary-verifier': {
        "helpers": ('src/verifier/interoperability/source_grounding.py',),
        "digest": 'sha256:492d8a9244a744b81d4d1ecb6bb06c1b3ddb5bdd5f340a37fdb697f8c1b3b402',
        "file_count": 2,
        "applies": (
            ('DATA', 'relation_boundary.py:511-517, 559-564, 251-294 canonical JSON source and target records with frames; exact-byte identity compared facet-wise (partitions absent)', ('src/verifier/interoperability/relation_boundary.py:251-294',)),
            ('RECEIPT', 'relation_boundary.py:582-605, 687-698 canonical receipt binds declaration, source, target, evidence and mechanism digests and checker coordinate; recheck reproduces bytes', ('src/verifier/interoperability/relation_boundary.py:582-605',)),
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BENCH', 'BOT', 'COLLECTIVE', 'EVENT', 'HUMAN', 'MODEL', 'OWNER', 'SIM', 'TIME', 'TOKEN'),
        "blocked": {
            'SPACE': 'SYNONYM_HIT:coordinate',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'Finite relation admission over one declared mapping; relation_boundary.py:70-141 enumerates no actor, trajectory, bearer, held-object, layer, loop, quorum, space, time, person or parameter fields; single declaration (479-484); no stepping; ENV profile and evidence lack dependency, config and resource fields (186-196, 352-376).',
        "auditor_closure": 'no actor, trajectory, bearer or held-object fields (relation_boundary.py:70-141); agency is not bound; no layers or shapes, loop, quorum, space, time, living person, holding or parameters (mechanism profile 183-196); no stepping; single declaration (479-484); ENV: profile and evidence lack dependency, config and resource fields (186-196, 352-376).',
        "effects": {'mapping_lookups': 2},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/relation_boundary.py:source_grounding:canonical_bytes',),
    },
    'vstd-runtime-authority-correspondence': {
        "helpers": ('src/verifier/interoperability/deriver_self_status.py', 'src/verifier/interoperability/network.py'),
        "digest": 'sha256:8a306564ec22bcfaf2bc43d13986d7663370fa03e4515f22bcde3dabd111cd5e',
        "file_count": 4,
        "applies": (
            ('EVENT', 'runtime_authority_correspondence.py:452-510 binds ordered trace events to sequence, event identity, actor scope and action. The trace leaves spatial coordinates and payload unestablished.', ('src/verifier/interoperability/runtime_authority_correspondence.py:452-458',)),
            ('RECEIPT', 'runtime_authority_correspondence.py:587-715, 884-1241 portable receipt binds declaration, retained evidence and deriver prerequisites; recheck compares bytes at 1233', ('src/verifier/interoperability/runtime_authority_correspondence.py:587-715',)),
        ),
        "dne": (),
        "blocked": {
            'ARCH': 'CLOSURE_MECHANISM_UNSTATED',
            'BOT': 'PROCESS_LAUNCH:2',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'SYNONYM_HIT:composite',
            'OWNER': 'SYNONYM_HIT:custody',
            'TOKEN': 'SYNONYM_HIT:credential,hmac,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'Derivation-process exchange and authority correspondence verifier; the mechanism launches a process (deriver_self_status.py:573 Popen) that the pinned scan does not count, so BOT and the other process-blocked kinds are gated; the remaining claimed kinds are not addressed by the closure text.',
        "auditor_closure": 'Imports stdlib plus network, with a lazy deriver_self_status import (747); actor_scope is opaque text (297-299, 456-457; disclaimer at 7); TraceEvent has no space or payload field (452-458); RuntimeCoordinate.platform is a string with no topology, capacity or allocation (244-249); transitions are binary (843, 1181); AuthorityModel is declarative and finite (network.py:510-511); ROLE shows permissions via transition mapping (1149-1161), without bearer, occupancy or lifecycle. Hazards: the deriver is caller-named and unsandboxed (deriver_self_status.py:16-17); the second child.wait at deriver_self_status.py:661 is unguarded after kill (suspected, not reproduced).',
        "effects": {'mapping_lookups': 104},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/deriver_self_status.py:network:canonical_bytes', 'src/verifier/interoperability/runtime_authority_correspondence.py:network:canonical_bytes'),
    },
    'vstd-selected-digest-verifier': {
        "helpers": ('src/verifier/core/evidence.py', 'src/verifier/core/geometry_io.py', 'src/verifier/interoperability/storage.py'),
        "digest": 'sha256:2cd76bc05487c6aa2e0c73aff5dd47b58f523e4230523789a332a0e888c33995',
        "file_count": 9,
        "applies": (
            ('RECEIPT', 'selected_execution.py:274-278 record binds request, evaluation, base64 evidence (core/evidence.py:242-247) and evidence_id; exact replay at 304-305', ('src/verifier/core/evidence.py:242-247',)),
        ),
        "dne": ('BENCH', 'EVENT'),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'BOT': 'PROCESS_LAUNCH:5',
            'COLLECTIVE': 'SYNONYM_HIT:group',
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'SYNONYM_HIT:ceiling',
            'OWNER': 'SYNONYM_HIT:possess',
            'TOKEN': 'SYNONYM_HIT:credential,token',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'selected_execution.py: Selected-host allowlist and fixed-source-digest verifier; exactly one proposition (137-139, 193-195); single state transition (264-267); no time field (closure); in-process only (docstring 4-8).',
        "auditor_closure": 'DigestHostPolicy (217-237) is an allowlist with no identity, role, delegation or attribution, and its docstring disclaims identity authentication (221-223); lifecycle is not enforced (285-286); dependency_ids are package dependencies (149), not layers or tensors; exactly one proposition (137-139, 193-195); request keys carry no dataset schema, partition or lineage (37); no time field; the locus address is an opaque equality parameter (166-167); in-process only (docstring 4-8); single state transition (264-267). A caller-named file is read (selected_execution.py:118 -> geometry_io.py:344-356) before host authorization (245); this is a read, and no write, subprocess, network or device call is reachable.',
        "effects": {'mapping_lookups': 58},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/core/evidence.py:certificate:canonical_digest', 'src/verifier/interoperability/selected_execution.py:verifier.core.certificate:canonical_digest'),
    },
    'vstd-silo-composition-qualification': {
        "helpers": ('src/verifier/interoperability/network.py', 'src/verifier/interoperability/authority_composition.py'),
        "digest": 'sha256:88636f683919f655d7d93b6bf665531c9a741fc1bdc7e2eb61998860fe43f333',
        "file_count": 5,
        "applies": (
        ),
        "dne": (),
        "blocked": {
            'AGENT': 'CLOSURE_MECHANISM_UNSTATED',
            'ARCH': 'KEYWORD_HIT:33',
            'BENCH': 'KEYWORD_HIT:1',
            'EVENT': 'KEYWORD_HIT:5',
            'HARNESS': 'KEYWORD_HIT:5',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'KEYWORD_HIT:7',
            'OWNER': 'KEYWORD_HIT:7',
            'TOKEN': 'SYNONYM_HIT:credential,nonce,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'Selected silo artifact acquisition and bounded composition qualification; the closure text addresses COLLECTIVE, ENV, HYPER, MODEL, RECEIPT, SPACE and SIM only, and none of the claimed kinds.',
        "auditor_closure": 'COLLECTIVE: members are digest strings, with no role graph or quorum (142-144); ENV: only byte and count constants (60, 77), with no software or host record (45-55); HYPER: check list (146-178) has no absorption rule; MODEL: the authority model is finite states and transitions (network.py:510-565), not trained parameters; RECEIPT: an in-process report with no replay or execution binding (45-55; claim boundary 25-27); SPACE: paths are read, with no migration; SIM: no state generation in this file.',
        "effects": {'mapping_lookups': 104},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/authority_composition.py:network:canonical_bytes',),
    },
    'vstd-source-grounding-verifier': {
        "helpers": (),
        "digest": 'sha256:b147a49b44974574c0f281b486e8dd962196cfe94a79efa68b68dd70b772eacb',
        "file_count": 1,
        "applies": (
            ('RECEIPT', 'source_grounding.py:171-196 binds declaration, source, certificate, profile, checker coordinate, assumptions and residuals (40-46); replay at 748-759', ('src/verifier/interoperability/source_grounding.py:171-196',)),
        ),
        "dne": ('ACTOR', 'AGENT', 'BENCH', 'BOT'),
        "blocked": {
            'ARCH': 'CLOSURE_MECHANISM_UNSTATED',
            'COLLECTIVE': 'CLOSURE_MECHANISM_UNSTATED',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'GRAPH': 'SYNONYM_HIT:node',
            'HARDWARE': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'MODEL': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'SYNONYM_HIT:coordinate',
            'TIME': 'CLOSURE_MECHANISM_UNSTATED',
            'TOKEN': 'CLOSURE_MECHANISM_UNSTATED',
            'TRAIN': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'source_grounding.py: Bounded source-grounding interpretation verifier over one declaration; no control, delegation or identity fields (146-155); one proposition per declaration (149-152); closed surface imports dataclasses, enum, hashlib, json, re and typing only.',
        "auditor_closure": 'declarer_coordinate (155, 451) is an unverified string; AUTHORITY_NOT_ESTABLISHED (41); no control, delegation or identity fields (146-155); one proposition per declaration (149-152); the DATA schema is a frame (72-76, 637-649) without partitions or lineage; GRAPH is a single path walk (485-491); SPACE path tuples are key paths (321-324); closed surface imports dataclasses, enum, hashlib, json, re and typing only.',
        "effects": {'mapping_lookups': 1},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-temporal-comb-measurement': {
        "helpers": (),
        "digest": 'sha256:d03079dc27318903fc46aca59b949edb1ab7393de43a8a24f04bdbe48448a4dd',
        "file_count": 1,
        "applies": (
            ('TIME', 'time_comb.py:58-97 and 172-177 define a nanosecond tooth grid, phase offset, and strictly increasing timestamps', ('src/verifier/hardware/time_comb.py:58-97',)),
            ('VERIFIER', 'time_comb.py:88-111 and 166-242 raise on the phase-jitter bound (105-109), enforce monotonicity (172-177), and decide the covert-channel result (219-231)', ('src/verifier/hardware/time_comb.py:88-111',)),
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BENCH', 'BOT', 'COLLECTIVE', 'EVENT', 'GRAPH', 'HYPER', 'IDENTITY', 'MODEL', 'OWNER', 'ROLE', 'SIM', 'TOKEN'),
        "blocked": {
            'ENV': 'BORDERLINE:firmware digest (55, 78-81) is environment-adjacent and not separated from the ENV criterion',
            'HUMAN': 'SYNONYM_HIT:individual',
            'SPACE': 'SYNONYM_HIT:coordinate',
            'TRAIN': 'SYNONYM_HIT:train',
        },
        "identity_basis": 'time_comb.py: Bounded timestamp, jitter and spacing measurement; fields are temporal and optical frequency only (41-56); EVENT input is bare integer timestamps with no space, action or payload (166-182); closed surface is stdlib only.',
        "auditor_closure": 'EVENT: input is bare integer timestamps, with no space, action or payload (time_comb.py:166-182); fields are temporal and optical frequency only (41-56); ENV: firmware digest only (55, 78-81); closed surface is stdlib only. Hazard: is_hardware_anchored (54, 254, 309) is never branched on and entropy_threshold_bits (161, 164) is unused, so the physical-containment claim is not enforced.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-typed-formation-certificate-producer': {
        "helpers": ('src/verifier/interoperability/formation_wire.py', 'src/verifier/interoperability/network.py'),
        "digest": 'sha256:daad0342e668115956662f82bfc2cfd2bc1cbdb98ba951aa62192c61fa7010a1',
        "file_count": 4,
        "applies": (
        ),
        "dne": ('AGENT', 'BOT', 'HARNESS'),
        "blocked": {
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HARDWARE': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'SYNONYM_HIT:composite',
            'OWNER': 'SYNONYM_HIT:custody',
            'TOKEN': 'SYNONYM_HIT:credential,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'formation_producer.py: Typed-formation certificate producer; closed surface imports only formation_wire, network and dataclasses (closure); single pass (40-92); no effects.',
        "auditor_closure": 'ARCH: typed FORM, PATH and CODE terms with no tensor or shape (21-29); HYPER: constructor list (47-89) has no absorption rule; RECEIPT: the certificate (93-99) binds subject, profile, steps and root, not execution or replay; SIM: single pass (40-92); DATA: term DAG with no partitions or lineage; closed surface imports only formation_wire, network and dataclasses.',
        "effects": {'mapping_lookups': 104},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/formation_producer.py:formation_wire:canonical_bytes', 'src/verifier/interoperability/formation_producer.py:formation_wire:decode_subject', 'src/verifier/interoperability/formation_producer.py:formation_wire:profile_digest', 'src/verifier/interoperability/formation_producer.py:formation_wire:references', 'src/verifier/interoperability/formation_wire.py:network:canonical_bytes'),
    },
    'vstd-typed-formation-checker': {
        "helpers": ('src/verifier/interoperability/formation_wire.py', 'src/verifier/interoperability/network.py', 'src/verifier/core/evidence.py'),
        "digest": 'sha256:43e70b71a5243eb173ce62d7a9e6b0cc5014143a290c2bfec1cca2cde6075775',
        "file_count": 7,
        "applies": (
        ),
        "dne": ('AGENT', 'BOT'),
        "blocked": {
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'SYNONYM_HIT:ceiling,composite',
            'OWNER': 'SYNONYM_HIT:custody',
            'TOKEN': 'SYNONYM_HIT:credential,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'Retained-source digest recomputation and finite typed-formation checker; closed import surface (formation_checker.py:21-34; formation_mechanism.py); one-pass checking (204-218).',
        "auditor_closure": 'RECEIPT: the check_formation report (164-172) is unversioned (reference_catalog.py:677) and binds no execution or replay; HARNESS: _decision (68-83) has no transcript or channel; HYPER: rule list (91-151) has no absorption rule; SIM: one-pass checking (204-218); the remaining exclusions follow from the closed import surface (formation_checker.py:21-34; formation_mechanism.py).',
        "effects": {'mapping_lookups': 113},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/core/evidence.py:certificate:canonical_digest', 'src/verifier/interoperability/formation_checker.py:formation_wire:canonical_bytes', 'src/verifier/interoperability/formation_checker.py:formation_wire:decode_certificate', 'src/verifier/interoperability/formation_checker.py:formation_wire:decode_subject', 'src/verifier/interoperability/formation_checker.py:formation_wire:profile_digest', 'src/verifier/interoperability/formation_checker.py:formation_wire:references', 'src/verifier/interoperability/formation_mechanism.py:formation_wire:canonical_bytes', 'src/verifier/interoperability/formation_mechanism.py:formation_wire:decode_subject', 'src/verifier/interoperability/formation_mechanism.py:formation_wire:profile_digest', 'src/verifier/interoperability/formation_wire.py:network:canonical_bytes'),
    },
    'vstd-typed-formation-receipt': {
        "helpers": ('src/verifier/interoperability/formation_wire.py', 'src/verifier/interoperability/network.py'),
        "digest": 'sha256:6bb73640687e0b4bf1adf55e0f5bb329835e327dd74b1fad665e89d32746d3de',
        "file_count": 6,
        "applies": (
            ('VERIFIER', 'formation_receipt.py:321-332 exact rehash and size checks; formation_storage.py:111-286 declaration and context checks (178-181, 266-279), bounded snapshot (200-202), recomputation (205-207, 217-218)', ('src/verifier/interoperability/formation_storage.py:111-286',)),
        ),
        "dne": ('AGENT', 'BOT', 'HARNESS'),
        "blocked": {
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HARDWARE': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'SYNONYM_HIT:composite',
            'OWNER': 'SYNONYM_HIT:custody',
            'TOKEN': 'SYNONYM_HIT:credential,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'formation_receipt.py, formation_storage.py: Portable package-subject receipt and retained inspection; no file-write import (receipt 12-17; storage 16-29); inspection is a computed report with no invocation or transcript (storage 132-133).',
        "auditor_closure": 'GRAPH: the census is a flat path-keyed list (formation_storage.py:155-168); HARNESS: inspection is a computed report with no invocation or transcript (storage 132-133); SPACE: logical-path lookup only; ENV: the receipt binds profile and selection digests only (receipt 309-316); no file-write import (receipt 12-17; storage 16-29).',
        "effects": {'mapping_lookups': 104},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/formation_checker.py:formation_wire:canonical_bytes', 'src/verifier/interoperability/formation_checker.py:formation_wire:decode_certificate', 'src/verifier/interoperability/formation_checker.py:formation_wire:decode_subject', 'src/verifier/interoperability/formation_checker.py:formation_wire:profile_digest', 'src/verifier/interoperability/formation_checker.py:formation_wire:references', 'src/verifier/interoperability/formation_receipt.py:formation_wire:profile_digest', 'src/verifier/interoperability/formation_receipt.py:network:canonical_bytes', 'src/verifier/interoperability/formation_storage.py:formation_wire:decode_certificate', 'src/verifier/interoperability/formation_storage.py:formation_wire:decode_subject', 'src/verifier/interoperability/formation_storage.py:formation_wire:profile_digest', 'src/verifier/interoperability/formation_storage.py:network:canonical_bytes', 'src/verifier/interoperability/formation_wire.py:network:canonical_bytes'),
    },
    'vstd-typed-formation-wire-protocol': {
        "helpers": ('src/verifier/interoperability/network.py',),
        "digest": 'sha256:bb3a02f2462516f3e7e547ba9f54109326db860dfedef7a93a15722fbf87efe4',
        "file_count": 3,
        "applies": (
        ),
        "dne": ('AGENT', 'BOT', 'EVENT', 'HARDWARE', 'HARNESS', 'HUMAN'),
        "blocked": {
            'HYPER': 'SYNONYM_HIT:composite',
            'OWNER': 'SYNONYM_HIT:custody',
            'TOKEN': 'SYNONYM_HIT:credential,signature',
            'TRAIN': 'SYNONYM_HIT:loss',
        },
        "identity_basis": 'formation_wire.py: PURE_DATA: a fixed inert rule declaration; profile_bytes() returns a constant and never executes it (58-88); the grammar is shape-checked only (186-196, 213-221).',
        "auditor_closure": 'PURE_DATA: a fixed inert rule declaration; profile_bytes() returns a constant and never executes it (58-88); VERIFIER: docstring (171-172) says finite syntax only and formation rules are checked independently, and the code checks shape, not types (186-196, 213-221); RECEIPT: certificate admission binds subject, profile, steps and root only (199-221); ENV: limit constants only (36-41); HYPER: constructor table (53-57) has no absorption rule.',
        "effects": {'mapping_lookups': 104},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/interoperability/formation_wire.py:network:canonical_bytes',),
    },
    'vstd-untraversability-verifier': {
        "helpers": ('src/verifier/core/evidence.py', 'src/verifier/interoperability/graph_topology.py', 'src/verifier/data/models.py'),
        "digest": 'sha256:4774d44326d8a65ddab7549abdc8e365da5f563f4acbd7b3c24af7e5b2b7004f',
        "file_count": 6,
        "applies": (
            ('GRAPH', 'untraversable.py:294-301, 1059-1084, 1263-1311 facts as vertices and hyperedges as edges, ordered (486, 578, 661), with closure computed', ('src/verifier/interoperability/untraversable.py:1059-1084',)),
            ('HYPER', 'untraversable.py:294-301 directed required-to-produced operands; 861-875 backward dependency cone; 327-353 ceilings; 1263-1311 monotone absorption', ('src/verifier/interoperability/untraversable.py:294-301',)),
            ('TIME', 'untraversable.py:357-371, 429-440 named-clock interval; ordering enforced at 431', ('src/verifier/interoperability/untraversable.py:357-371',)),
        ),
        "dne": (),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'ARCH': 'KEYWORD_HIT:1',
            'BOT': 'PROCESS_LAUNCH:5',
            'COLLECTIVE': 'KEYWORD_HIT:85',
            'EVENT': 'KEYWORD_HIT:254',
            'HUMAN': 'SYNONYM_HIT:human,individual',
            'SPACE': 'SYNONYM_HIT:address,coordinate,location,network',
        },
        "identity_basis": "Trusted-callback controller and finite untraversability observer; every claimed kind is blocked by a mechanical gate (process launch in the transitive closure; synonym hits; callbacks by the source's own statement).",
        "auditor_closure": 'Imports are stdlib plus core.evidence, data.models and graph_topology, with no subprocess, socket, or open beyond implementation_file_digest; observer_id is opaque (240-249); FactBinding holds commitment digests only (222-236); ObservationInterval is an interval, not an occurrence (357-371); resource ceilings are analysis budgets (327-353); capabilities gate edges as permissions only (1217-1258). Physical consequence: the traversability verdict could inform robot routing, but this module has no actuation endpoint; kinds are unaffected.',
        "effects": {'mapping_lookups': 14},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('src/verifier/core/evidence.py:certificate:canonical_digest',),
        "closure_digest": 'sha256:9d26c11144d0ec5daf63afff593a96485de06e0d4f06a22ecefc07e95addebea',
        "closure_file_count": 19,
        "closure_hit_disposition": "Agent-reviewed 2026-10-16 at the current dirty coordinate of policy.py and graph_topology.py. The transitive closure is pinned because the one-hop digest does not cover it. COLLECTIVE 64->85 is +19 'member' and +2 'members' in data/policy.py: per-decision member facts (subject sets, member_values, decision-evidence docstrings), with no group, quorum or vote semantics. graph_topology.py contributes 0 COLLECTIVE hits. The cell stays blocked, not retained; no retained DNE exists for this object. GRAPH 616->622 (graph_topology.py MAX_GRAPH_* limit keys) and VERIFIER 283->287 (policy.py 'verdict') feed no blocked or retained gate for this object: GRAPH is applied and VERIFIER is unclaimed.",
    },
    'vstd-vgsat-architecture-documents': {
        "helpers": (),
        "digest": 'sha256:5c341ab64e3433f3c3a1ba042fd08a927e3121b753e7e05be8ae8eae25da098f',
        "file_count": 3,
        "applies": (
            ('ENV', 'README.md:27-34, 66-70; ARCHITECTURE.md:66-75 Python 3.12, pins, environment variables and timing environment', ('experiments/verifier_guided_sat/README.md:66-70',)),
            ('GRAPH', 'ARCHITECTURE.md:49-52 per-record edges: instance to route to formula to solver to candidate to native verdict', ('experiments/verifier_guided_sat/ARCHITECTURE.md:49-52',)),
            ('HARNESS', 'ARCHITECTURE.md:10, 16-34, 66-75 the harness validates the closed route language and accounts for all work', ('experiments/verifier_guided_sat/ARCHITECTURE.md:10-10',)),
            ('TIME', 'ARCHITECTURE.md:66-75 perf_counter_ns durations and an ordered probe-then-final-record sequence', ('experiments/verifier_guided_sat/ARCHITECTURE.md:66-75',)),
            ('VERIFIER', 'VERIFIER_OBJECT_CONTRACT.md:5-33, 37-52 exact method, source digest and four-state result semantics', ('experiments/verifier_guided_sat/VERIFIER_OBJECT_CONTRACT.md:5-33',)),
        ),
        "dne": ('AGENT', 'OWNER', 'SIM', 'TRAIN'),
        "blocked": {
            'COLLECTIVE': 'SYNONYM_HIT:group',
            'TOKEN': 'SYNONYM_HIT:credential',
        },
        "identity_basis": 'ARCHITECTURE.md, README.md, VERIFIER_OBJECT_CONTRACT.md: Markdown architecture and experiment-contract prose; the documents describe behavior and execute nothing (closure); no imports, calls or execution.',
        "auditor_closure": 'The documents describe behavior and execute nothing. AGENT: one request per arm and instance (PREREGISTRATION.md:19); HARDWARE: README.md:27 names only the operating system and Python; IDENTITY: the model identity is withheld (README.md:68); ROLE: the native verifier is authoritative per candidate only (README.md:23).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-artifact-audit': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/canonical.py',),
        "digest": 'sha256:e83e1dfda247905aca91cccb123d66aef7e1c5ffe05ae06cef238a20a0689607',
        "file_count": 4,
        "applies": (
        ),
        "dne": ('AGENT', 'BOT', 'HARDWARE', 'SIM', 'TRAIN'),
        "blocked": {
            'ACTOR': 'SYNONYM_HIT:user',
            'COLLECTIVE': 'CLOSURE_MECHANISM_UNSTATED',
            'ENV': 'SYNONYM_HIT:venv',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'IDENTITY': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'SYNONYM_HIT:address,location',
        },
        "identity_basis": 'artifact-manifest.json, engineering-surface.json, audit.py: Public-text scanner, engineering-surface census and manifest materializer; imports gzip, re, pathlib, typing and canonical (no ML, simulation, device or network module); no code probes devices (live-blocked.json records device readings as data).',
        "auditor_closure": 'Imports gzip, re, pathlib, typing and canonical; HUMAN: the email regex (21) matches address strings only, and engineering-surface.json:29 marks human time UNKNOWN; LIVE_DEVICE: results/live-blocked.json records device readings as data, and no code here probes devices. Hazard: manifest and surface are two sequential non-atomic writes (audit.py:148-149).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-baseline-encoding-policy': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/route.py',),
        "digest": 'sha256:9387ec6b7eb5afbaa5d10783d39fdd9281debb598f321482856eb6ad4aa6a15e',
        "file_count": 3,
        "applies": (
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BOT', 'HARDWARE', 'SIM', 'TIME', 'TRAIN'),
        "blocked": {
            'DATA': 'CLOSURE_MECHANISM_UNSTATED',
            'ENV': 'CLOSURE_MECHANISM_UNSTATED',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'SYNONYM_HIT:composite',
            'IDENTITY': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'RECEIPT': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'SYNONYM_HIT:location',
            'TOKEN': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'baselines.py: Route-construction encodings for three bounded generators; closed surface imports math.isqrt, typing, sympy and the route constant; no external effects (closure); imports contain no ML module.',
        "auditor_closure": 'Closed surface: imports math.isqrt, typing, sympy and the route constant; no external effects; graph edges (77-78, 86) are constraint inputs, not a graph subject. Hazard: the factor domain assumes balanced factors from bit length (114-125), so the complete claim (125) is conditional on an untested assumption.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest',),
    },
    'vstd-vgsat-benchmark-controller': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/analysis.py', 'experiments/verifier_guided_sat/verifier_guided_sat/harness.py', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py', 'experiments/verifier_guided_sat/verifier_guided_sat/instances.py', 'experiments/verifier_guided_sat/verifier_guided_sat/lm_backend.py', 'experiments/verifier_guided_sat/verifier_guided_sat/metrics.py', 'experiments/verifier_guided_sat/verifier_guided_sat/freeze.py', 'experiments/verifier_guided_sat/verifier_guided_sat/prompts.py'),
        "digest": 'sha256:0abcf6a83656394221a00bcb864e23540095b2e842797a71f556972d59c359b1',
        "file_count": 18,
        "applies": (
        ),
        "dne": ('ARCH', 'SIM'),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'BOT': 'PROCESS_LAUNCH:5',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human,individual',
            'OWNER': 'KEYWORD_HIT:52',
            'SPACE': 'SYNONYM_HIT:address,coordinate,location,network',
            'TRAIN': 'KEYWORD_HIT:2',
        },
        "identity_basis": 'benchmark.py: Mode-selected benchmark orchestration controller; no candidate check, parameters, simulation or spatial fields (closure); imports are argparse, platform, sys, datetime, pathlib, time, typing plus local modules.',
        "auditor_closure": 'Imports argparse, platform, sys, datetime, pathlib, time and typing plus local modules; one-shot per arm, with the loop broken only on LM failure (benchmark.py:107-108, 124-125); no candidate check, parameters, simulation or spatial fields. Hazards: in-process solver and native verification without a wall-clock bound (harness.py:312, 314); network timeout 180 s per socket operation (lm_backend.py:94-102).',
        "effects": {'mapping_lookups': 4},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/freeze.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/harness.py:baselines:canonical_route', 'experiments/verifier_guided_sat/verifier_guided_sat/instances.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_bytes', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-canonical-artifact-io': {
        "helpers": (),
        "digest": 'sha256:5c4f01f980caf83ef5368b302fa75179b4c3f3caea5b315f1bdec014c60bed0f',
        "file_count": 1,
        "applies": (
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BOT', 'HARDWARE', 'HARNESS', 'MODEL', 'RECEIPT', 'SIM', 'TRAIN'),
        "blocked": {
            'BENCH': 'CLOSURE_MECHANISM_UNSTATED',
            'COLLECTIVE': 'CLOSURE_MECHANISM_UNSTATED',
            'DATA': 'CLOSURE_MECHANISM_UNSTATED',
            'ENV': 'CLOSURE_MECHANISM_UNSTATED',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'GRAPH': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'IDENTITY': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'SYNONYM_HIT:location',
            'TIME': 'CLOSURE_MECHANISM_UNSTATED',
            'TOKEN': 'CLOSURE_MECHANISM_UNSTATED',
            'VERIFIER': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'canonical.py: Deterministic JSON serialization, hashing and local artifact I/O; calls are sha256, gzip, json and Path I/O only; no device, network, subprocess, model or monetary effect (closure); imports hashlib, gzip, json, pathlib and typing.',
        "auditor_closure": 'Imports hashlib, gzip, json, pathlib and typing; calls are sha256, gzip, json and Path I/O only; no device, network, subprocess, model or monetary effect; digests are not receipts; paths carry no layout semantics. Hazard: write_json (41-46) writes in place and is not atomic.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-environment-declarations': {
        "helpers": (),
        "digest": 'sha256:88b32caec60406bc5408efc2cee93689393bc0b6170774f9aed5bbf98ad58905',
        "file_count": 3,
        "applies": (
            ('HARDWARE', 'selected-tools.lock:18, 29, 40-41 substrate (CUDA, WSL, native Windows) and 32 GiB memory envelope; no topology or allocation', ('experiments/verifier_guided_sat/selected-tools.lock:18-18',)),
        ),
        "dne": ('ACTOR', 'AGENT', 'COLLECTIVE', 'DATA', 'EVENT', 'HUMAN', 'HYPER', 'OWNER', 'RECEIPT', 'ROLE', 'SIM', 'TIME', 'TRAIN'),
        "blocked": {},
        "identity_basis": 'Declarations only (.gitignore, requirements pins, selected-tools.lock); URLs appear as text and are not fetched (closure); no device probed; no timestamps; no subject or replay binding (RECEIPT).',
        "auditor_closure": 'Declarations only: the .gitignore rule, pins and lock; URLs appear as text (selected-tools.lock:9, 21-23, 32, 42-43, 53-54, 58-69) and are not fetched; no device is probed; RECEIPT: no subject or replay binding; TIME: no timestamps.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-freeze-ledger': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/canonical.py', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py', 'experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py'),
        "digest": 'sha256:19e3dc710801d94d4b532f80ca7560e769910489c4f0e5316936cb2950b413df',
        "file_count": 8,
        "applies": (
            ('ENV', 'freeze.py:62-63, 103-105 solver configuration and binding; FROZEN_FILES (20, 45) dependency and lock digests and solver pins', ('experiments/verifier_guided_sat/verifier_guided_sat/freeze.py:62-63',)),
        ),
        "dne": ('AGENT', 'ARCH', 'BOT', 'SIM', 'TOKEN', 'TRAIN'),
        "blocked": {
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'Freeze creation and validation over file, contract and solver-configuration digests; no is_solution call (freeze.py:51-54); no parameters pinned; no actor, role, token or trajectory fields (closure).',
        "auditor_closure": 'freeze.py:51-54 computes contract digests only (no is_solution call); no parameters are pinned; the instance manifest is pinned by digest only (43); no actor, role, token or trajectory fields. Hazard: freeze.py:58 embeds wall-clock freeze_date_utc in the digested payload; freeze.py:59 and 80 hard-code held-out-start flags.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/freeze.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-independent-record-validator': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py', 'experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py'),
        "digest": 'sha256:a5be79b97785236a85604df0580f48349d01ed4e2b954812926ac60861b5970c',
        "file_count": 6,
        "applies": (
            ('RECEIPT', 'independent_validation.py:21-91 subject digests (41-53), execution replay with prerequisites (61-80, 84-90)', ('experiments/verifier_guided_sat/verifier_guided_sat/independent_validation.py:21-91',)),
        ),
        "dne": ('AGENT', 'ARCH', 'BOT', 'HARNESS', 'SIM', 'TRAIN'),
        "blocked": {
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'SYNONYM_HIT:composite',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'SYNONYM_HIT:location',
            'TOKEN': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'independent_validation.py: Separately implemented record replay validator; no clock, device, network or subprocess (closure); imports hashlib, json, pathlib and typing plus runtime load_verifier and pysat.',
        "auditor_closure": 'Imports hashlib, json, pathlib and typing; runtime imports external_verifiers.load_verifier (73) and pysat (171); no clock, device, network or subprocess. Surprise: the module claims independence (3-8), but its native leg and canonical digests come from external_verifiers, which imports canonical (external_verifiers.py:14, 63-64).',
        "effects": {'mapping_lookups': 3},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-instance-corpus': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py',),
        "digest": 'sha256:d3d4d45d91204c5a1215f8d40bd3f715f0069303002cc8aedc8c6fed7c5e1f30',
        "file_count": 5,
        "applies": (
        ),
        "dne": ('AGENT', 'ARCH', 'BOT', 'COLLECTIVE', 'EVENT', 'HARNESS', 'MODEL', 'OWNER', 'TOKEN', 'TRAIN'),
        "blocked": {
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'SYNONYM_HIT:composite',
            'SIM': 'BORDERLINE:seeded instance materialization (instances.py) is generative; the SIM criterion needs state and transitions, which the closure does not establish',
            'SPACE': 'SYNONYM_HIT:location',
        },
        "identity_basis": 'manifest.json, instances.py: Instance manifest (data) and loader; manifest keys carry no software, dependency or resource fields (closure); BOT has no loop, actuation or observation (closure); the manifest is a representation, not an occurrence or a holding.',
        "auditor_closure": 'BOT: no loop, actuation or observation; ENV: manifest keys carry no software, dependency or resource fields; VERIFIER: no decision procedure in this module; closed surface is stdlib plus local modules. Hazard: the loader checks only the self-digest (instances.py:56-58); entry domain, role, seed and instance identifier are not checked against DOMAIN_PLAN.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/instances.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-metric-contract': {
        "helpers": (),
        "digest": 'sha256:5b77c94f5b7d0e90ecb3159270b86a1cdba5358154a78d20d508697ad97a3f76',
        "file_count": 2,
        "applies": (
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BOT', 'HARDWARE', 'SIM', 'TRAIN'),
        "blocked": {
            'COLLECTIVE': 'SYNONYM_HIT:group',
            'ENV': 'CLOSURE_MECHANISM_UNSTATED',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'GRAPH': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'IDENTITY': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'RECEIPT': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'metrics.schema.json, metrics.py: Scoring-only trial-metric schema and aggregator; stdlib only (closure); token counts are usage accounting, not token holdings (39-40).',
        "auditor_closure": 'Closed surface: stdlib only; scoring-only row; token counts (39-40) are usage accounting, not token holdings. Coverage hazard: missing or non-integer fields are summed as zero (metrics.py:80-85) and partial token coverage undercounts silently (88-94).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-model-endpoint-harness': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/harness.py',),
        "digest": 'sha256:267548282871d95dae0b8d99b94da0fe8d02b98b804182cf8d0a117341ef6ffd',
        "file_count": 9,
        "applies": (
        ),
        "dne": ('ARCH', 'SIM'),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'BOT': 'PROCESS_LAUNCH:5',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human,individual',
            'OWNER': 'KEYWORD_HIT:52',
            'SPACE': 'SYNONYM_HIT:address,coordinate,location,network',
            'TRAIN': 'KEYWORD_HIT:2',
        },
        "identity_basis": 'One-shot OpenAI-compatible HTTP client for a configured endpoint; one request per call (lm_backend.py:80-123); the credential is read from the environment and withheld (63, 92-93); imports contain no ML module.',
        "auditor_closure": 'MODEL: the model is an opaque string (56, 62), with no parameter or architecture binding; AGENT: a single request per call (80-123); IDENTITY: presentation only (92-93); EVENT: no spatial coordinate. The network call is an HTTP POST to a configured endpoint with a 180 s socket timeout and no total deadline (lm_backend.py:94-102), and the response is read without a size limit (103). The credential is read from the environment and withheld (63, 92-93).',
        "effects": {'mapping_lookups': 4},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/harness.py:baselines:canonical_route', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_bytes', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-model-prompt-policy': {
        "helpers": (),
        "digest": 'sha256:107791142e19aa9493f42d3d793d6561e94c5c1860357b0c858f01cde0928741',
        "file_count": 4,
        "applies": (
        ),
        "dne": ('AGENT', 'ARCH', 'BOT', 'COLLECTIVE', 'ENV', 'EVENT', 'GRAPH', 'HARDWARE', 'HUMAN', 'HYPER', 'IDENTITY', 'OWNER', 'RECEIPT', 'ROLE', 'SIM', 'SPACE', 'TOKEN'),
        "blocked": {
            'ACTOR': 'SYNONYM_HIT:user',
        },
        "identity_basis": 'Frozen prompt templates and a pure renderer; prompt text is data consumed as model input (benchmark.py:90-112); one completion per call (harness.py:95, 192); system.txt:1 assigns acceptance to the native verifier, a referent to a role rather than a role-bearing object; closure: json, pathlib and typing only.',
        "auditor_closure": 'ROLE: system.txt:1 states that the native verifier decides acceptance, not the model; AGENT: one completion per call (harness.py:95, 192); closed surface is json, pathlib and typing; prompt text is data consumed as model input (benchmark.py:90-112). Hazard: sequential str.replace (prompts.py:22-24) would substitute a placeholder literal appearing in instance data (not observed).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-native-verifier-adapters': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py', 'experiments/verifier_guided_sat/verifier_guided_sat/canonical.py'),
        "digest": 'sha256:e60080b54fb2f3c45a5b8de45bd625aa2801a9d1bfc51d175490feae27fa96d8',
        "file_count": 8,
        "applies": (
            ('GRAPH', 'graph_isomorphism.py:73-83 and 160-194 vertices, edges, edge preservation and edge-count closure for the graph-isomorphism domain', ('experiments/verifier_guided_sat/vendor/algotune/graph_isomorphism/graph_isomorphism.py:73-83',)),
            ('TIME', 'external_verifiers.py:47, 55, 61 perf_counter_ns elapsed interval', ('experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:47-47',)),
        ),
        "dne": ('AGENT', 'ARCH', 'BOT', 'TOKEN', 'TRAIN'),
        "blocked": {
            'COLLECTIVE': 'CLOSURE_MECHANISM_UNSTATED',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'SYNONYM_HIT:composite',
            'MODEL': 'SYNONYM_HIT:parameter',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'BORDERLINE:RNG-driven problem generator (generate_problem) is generative; SIM needs state and transitions, which the closure does not establish',
        },
        "identity_basis": 'Vendored AlgoTune predicates and candidate invocation; predicates are pure checks (closure); RNG appears only in generate_problem (graph_isomorphism.py:32-33; stable_matching.py:24-28); no learned parameters or token fields; no device access (closure).',
        "auditor_closure": 'external_verifiers.py:22-28 and 97-128 hold no identity or role; predicates are pure checks; the RNG appears only in generate_problem (graph_isomorphism.py:32-33; stable_matching.py:24-28); no learned parameters or token fields; generate_problem (external_verifiers.py:30-37) returns without storing; budgets are declared none (107-110); imports are io, logging, random, networkx, numpy and sympy with no device access. Hazards: in-process task.is_solution with no timeout (external_verifiers.py:49); digests outside the try block (59-65); the source digest is read from disk per load while the executed class comes from sys.modules (101, 141-154).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-noise-measurement': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py', 'experiments/verifier_guided_sat/verifier_guided_sat/instances.py', 'experiments/verifier_guided_sat/verifier_guided_sat/harness.py'),
        "digest": 'sha256:37df67801dc779490636850e0e135cb258e16ea5be966ac826642dc39410028d',
        "file_count": 13,
        "applies": (
        ),
        "dne": (),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'ARCH': 'CLOSURE_MECHANISM_UNSTATED',
            'BOT': 'PROCESS_LAUNCH:5',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human,individual',
            'OWNER': 'KEYWORD_HIT:52',
            'SIM': 'BORDERLINE:repeated Arm-A executions (noise.py) are measurement, and the closure does not state that no generative state is carried',
            'SPACE': 'SYNONYM_HIT:address,coordinate,location,network',
            'TRAIN': 'KEYWORD_HIT:2',
        },
        "identity_basis": 'Repeated development-domain timing observations and the aggregate threshold derivation; the closure establishes no host, device, dependency or resource fields but does not address the claimed kinds; the repeated executions are measurements, not a simulation.',
        "auditor_closure": 'development-noise.json:1-7 rows carry no host, device, dependency or resource fields; the file is a timing statistic, not an execution or verifier. Hazards: one host measurement is pinned as the threshold (noise.py:46; freeze.py:50, 76-79) with no host, load or power metadata; the domain label is hard-coded (noise.py:49).',
        "effects": {'mapping_lookups': 4},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/harness.py:baselines:canonical_route', 'experiments/verifier_guided_sat/verifier_guided_sat/instances.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_bytes', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-package-marker': {
        "helpers": (),
        "digest": 'sha256:823434e7377bbc406089eba25e1f4d023f9b11a4d3d7f1d90a02963e3f36f26a',
        "file_count": 1,
        "applies": (
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BENCH', 'BOT', 'COLLECTIVE', 'ENV', 'EVENT', 'GRAPH', 'HARDWARE', 'HARNESS', 'HUMAN', 'HYPER', 'IDENTITY', 'MODEL', 'OWNER', 'RECEIPT', 'ROLE', 'SIM', 'SPACE', 'TIME', 'TOKEN', 'TRAIN'),
        "blocked": {
            'VERIFIER': 'SYNONYM_HIT:verif',
        },
        "identity_basis": '__init__.py: Inert package marker: one constant (EXPERIMENT_VERSION), no imports beyond __future__, no calls, no effects (closure).',
        "auditor_closure": "The only statement is the constant EXPERIMENT_VERSION (line 11); no imports beyond __future__; the docstring's statement that it adds no required verifier-standard dependency holds for this file.",
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-provenance-record-binding': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/canonical.py', 'experiments/verifier_guided_sat/verifier_guided_sat/contracts.py', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py', 'experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py', 'experiments/verifier_guided_sat/verifier_guided_sat/independent_validation.py'),
        "digest": 'sha256:121468210b3cfb5f0156b25110bfa213e6fa1d19b3cd9947b01d5bfc66006369',
        "file_count": 9,
        "applies": (
        ),
        "dne": (),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'ARCH': 'CLOSURE_MECHANISM_UNSTATED',
            'BOT': 'PROCESS_LAUNCH:5',
            'HUMAN': 'SYNONYM_HIT:human,individual',
            'SIM': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'SYNONYM_HIT:address,coordinate,location,network',
        },
        "identity_basis": 'Non-normative experiment record and provenance-graph binding; ARCH and SIM are not addressed by the closure text; the re-solve and re-verify paths are unbounded (185-187, 196).',
        "auditor_closure": 'HYPER: ports and a chain exist, but no absorption rule and no ceiling semantics (resource_bounds 84 is stored data); EVENT: no spatial coordinate; MODEL: the LM observation is stored as payload only (vstd_binding.py); DATA: artifacts are bound digests (65-111), not the represented dataset; public_environment is a pointer placeholder (304). Hazards: BASE_SHA and repository name are hard-coded on every edge (30, 302); re-solve and native re-verify are unbounded (185-187, 196).',
        "effects": {'mapping_lookups': 4},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_bytes', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-public-result-records': {
        "helpers": (),
        "digest": 'sha256:cce2e7a81a68ea63f12b13b23e9cf4bc7c5303077fd96c807bae42579f7f6c84',
        "file_count": 4,
        "applies": (
            ('ENV', 'selected-tools.lock:47-77; PUBLIC_RESULT.md:37-47 pinned Python, solver and verifier versions; reproduction boundary', ('experiments/verifier_guided_sat/PUBLIC_RESULT.md:37-47',)),
            ('HARDWARE', 'PUBLIC_RESULT.md:17, 19-22; selected-tools.lock:29, 40-41 GPU memory capacity (24,564 MiB), allocation (23,750 MiB), observation (389 MiB free) and a 32 GiB WSL envelope; no topology', ('experiments/verifier_guided_sat/PUBLIC_RESULT.md:17-17',)),
        ),
        "dne": (),
        "blocked": {},
        "identity_basis": 'Retained public audit, compressed baseline result, baseline report and fail-closed live-runtime blocker record; no DNE claimed in the prior overlay.',
        "auditor_closure": 'PUBLIC_RESULT.md, PUBLIC_AUDIT.md and live-blocked.json are records: live_trial_count is 0 (live-blocked.json:37) and trials is empty (41); EVENT: no spatial field; HYPER: flat hypothesis table (PUBLIC_RESULT.md:24-35); ROLE: identity and authority claims prohibited (PUBLIC_RESULT.md:143-144); SPACE: paths forbidden (PUBLIC_AUDIT.md:31-33).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-regression-harness': {
        "helpers": (),
        "digest": 'sha256:3429302a72aefdbade6074311e0053fde5658810d3a7822963941b3fc666eb05',
        "file_count": 10,
        "applies": (
        ),
        "dne": ('AGENT', 'EVENT', 'HYPER', 'SIM', 'TRAIN'),
        "blocked": {
            'ACTOR': 'SYNONYM_HIT:user',
            'ARCH': 'SYNONYM_HIT:shape',
            'COLLECTIVE': 'SYNONYM_HIT:group',
            'HARDWARE': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'Adversarial regression test suite; imports limited to pytest, jsonschema, stdlib and repository modules; test_lm_boundary.py:25 declares fixtures to be non-evidence; no identity, loop or learned artifact (closure); perf_counter_ns used only as harness input (test_vstd_binding.py:58, 92).',
        "auditor_closure": 'Imports limited to pytest, jsonschema, stdlib and repository modules; test_lm_boundary.py:25 declares fixtures to be non-evidence; no identity, loop, learned artifact or composite beyond the tested objects; EVENT: perf_counter_ns is used only as harness input (test_vstd_binding.py:58, 92). Surprise: test_lm_boundary.py:120-135 is named for a real backend failure but injects a fixture exception.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-reserve-verifiers': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/canonical.py', 'experiments/verifier_guided_sat/verifier_guided_sat/contracts.py'),
        "digest": 'sha256:ba89c64ef0573357a22f9a8c4d1bcdaa521d08efb02e884ff2a0a2f1186df136',
        "file_count": 3,
        "applies": (
            ('TIME', 'reserve_verifiers.py:31, 41 read a clock twice and compute an elapsed interval', ('experiments/verifier_guided_sat/verifier_guided_sat/reserve_verifiers.py:31-31',)),
        ),
        "dne": ('AGENT', 'ARCH', 'BOT', 'HARDWARE', 'HARNESS', 'MODEL', 'TRAIN'),
        "blocked": {
            'ACTOR': 'SYNONYM_HIT:reviewer',
            'COLLECTIVE': 'CLOSURE_MECHANISM_UNSTATED',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'SYNONYM_HIT:composite',
            'IDENTITY': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'CLOSURE_MECHANISM_UNSTATED',
            'TOKEN': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'reserve_verifiers.py: Predeclared alternate verifier adapters; closed surface imports time, typing, networkx, sympy, matching.games, canonical and contracts; no device, network, subprocess or model (closure); reserve is not called by harness or benchmark (only tests).',
        "auditor_closure": 'Closed surface: imports time, typing, networkx, sympy, matching.games, canonical and contracts; no device, network, subprocess or model; the domain registry is in-process data (26-34); reserve calls private upstream _match (66-67) and is not called by harness or benchmark (only tests).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/reserve_verifiers.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-result-classification-policy': {
        "helpers": (),
        "digest": 'sha256:9d0d40f9dbadfbf81ecfc8dbda46b4ff8e755f7381dfd495610e132340ab5eb1',
        "file_count": 1,
        "applies": (
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BOT', 'HARDWARE', 'HARNESS', 'SIM', 'TRAIN'),
        "blocked": {
            'COLLECTIVE': 'CLOSURE_MECHANISM_UNSTATED',
            'DATA': 'CLOSURE_MECHANISM_UNSTATED',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'CLOSURE_MECHANISM_UNSTATED',
            'HYPER': 'BORDERLINE:threshold precedence (analysis.py:124-146) may be read as absorption',
            'IDENTITY': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'CLOSURE_MECHANISM_UNSTATED',
            'TOKEN': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'analysis.py: Preregistered result classifier over recorded outcomes; collections and typing only (closure); no problem set, oracle or budget (closure); no effects.',
        "auditor_closure": 'Collections and typing only; classifies recorded outcomes from durations and counts (analysis.py:15-150); no problem set, oracle or budget. Hazard: a missing total_time_to_outcome_ns defaults to 0 (analysis.py:113-116), so a missing arm C total yields improvement 1.0 and can pass the threshold (fail-open; code-trace only, not executed). Literal counts 20 and 40 are not linked to instances.py:17.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-result-validator': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/analysis.py', 'experiments/verifier_guided_sat/verifier_guided_sat/independent_validation.py', 'experiments/verifier_guided_sat/verifier_guided_sat/metrics.py', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py', 'experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py'),
        "digest": 'sha256:7a4a344330f02647d317a8908fdb0f110c1f1e2d24d8b20aa9dabeea8a9f03b9',
        "file_count": 12,
        "applies": (
        ),
        "dne": ('EVENT',),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'ARCH': 'CLOSURE_MECHANISM_UNSTATED',
            'BOT': 'PROCESS_LAUNCH:5',
            'HUMAN': 'SYNONYM_HIT:human,individual',
            'SIM': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'SYNONYM_HIT:address,coordinate,location,network',
        },
        "identity_basis": 'result_validator.py: Fail-closed result validator; no actor, role, time or environment fields of its own (closure); time is not a field of the validator, so EVENT is addressed by its absence of spatial and temporal fields.',
        "auditor_closure": 'Re-executes SAT and native verifiers through imported validators (44-47); recomputes scoring only; checks status vocabulary and claim consistency (16-26, 59-62); no actor, role, time or environment fields of its own. Hazards: re-execution is unbounded in-process (44-46); BLOCKED branch requires freeze_digest and live_trial_count (84-89) that benchmark.py never writes.',
        "effects": {'mapping_lookups': 4},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_bytes', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-route-compiler': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/canonical.py',),
        "digest": 'sha256:45a128850a259994bf71d05fd29a49290851846e4464341fda7a4860d3ae63ce',
        "file_count": 2,
        "applies": (
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BOT', 'DATA', 'GRAPH', 'HARDWARE', 'RECEIPT', 'SIM', 'TRAIN'),
        "blocked": {
            'ENV': 'CLOSURE_MECHANISM_UNSTATED',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'IDENTITY': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SPACE': 'SYNONYM_HIT:location',
            'TIME': 'CLOSURE_MECHANISM_UNSTATED',
            'TOKEN': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'route.py: Closed route validation and deterministic one-hot CNF compilation; no external calls (closure); the compiled CNF is data, not a graph, architecture, verifier or receipt (closure).',
        "auditor_closure": 'Closed surface: imports dataclasses, itertools, typing and canonical; no external calls. The compiled CNF is data, not a graph, architecture, verifier or receipt; receipt binding is in vstd_binding.py. Hazard: allowed_pairs with values outside slot domains are silently dropped (route.py:302-306) although the language is stated as closed (152-155).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest',),
    },
    'vstd-vgsat-sat-backend': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/route.py',),
        "digest": 'sha256:d5adbee398f0b76d9fa14ce5421580c3c8d2418ab47470a5326f43755186db25',
        "file_count": 3,
        "applies": (
            ('ENV', 'sat_backend.py:59-80 software identity (engine 3.0.0 and binding python-sat 1.9.dev15 are constants, not checked against installed packages); configuration (64-67, 76); the conflict budget as resource, pinned to None', ('experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py:59-80',)),
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'BOT', 'HARDWARE', 'TRAIN'),
        "blocked": {
            'DATA': 'CLOSURE_MECHANISM_UNSTATED',
            'EVENT': 'CLOSURE_MECHANISM_UNSTATED',
            'GRAPH': 'CLOSURE_MECHANISM_UNSTATED',
            'HARNESS': 'BORDERLINE:solver invocation wrapper is a tool boundary, which the HARNESS criterion names',
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'CLOSURE_MECHANISM_UNSTATED',
            'IDENTITY': 'CLOSURE_MECHANISM_UNSTATED',
            'OWNER': 'CLOSURE_MECHANISM_UNSTATED',
            'ROLE': 'CLOSURE_MECHANISM_UNSTATED',
            'SIM': 'BORDERLINE:the CDCL search has state transitions, which SIM names',
            'SPACE': 'SYNONYM_HIT:location',
            'TOKEN': 'CLOSURE_MECHANISM_UNSTATED',
        },
        "identity_basis": 'sat_backend.py: Pinned solver invocation; closed surface dataclasses, enum, time, typing and route (closure); the SAT model is an assignment, not trained parameters (closure); no device or network import.',
        "auditor_closure": 'Closed surface: dataclasses, enum, time, typing and route. Hazard: the solver is in-process with no wall-clock bound and a conflict budget pinned to None (sat_backend.py:64, 76, 92-97; freeze-manifest.json:44), so solve() is unbounded. The SAT model is an assignment (21-34, 82-126), not trained parameters.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest',),
    },
    'vstd-vgsat-study-governance': {
        "helpers": (),
        "digest": 'sha256:4c9bbd1094c9b90594593dd6cad8333145eeb103a657f3f244d16e7744e6ee98',
        "file_count": 4,
        "applies": (
            ('HARNESS', 'PREREGISTRATION.md:19-42 frozen harness policy, one-request limit and timing instrumentation', ('experiments/verifier_guided_sat/PREREGISTRATION.md:19-42',)),
            ('VERIFIER', 'PREREGISTRATION.md:44-70, 78-83 eight-condition primary criterion and frozen precedence (implemented at analysis.py:124-146)', ('experiments/verifier_guided_sat/PREREGISTRATION.md:44-70',)),
        ),
        "dne": ('ACTOR', 'AGENT', 'ARCH', 'COLLECTIVE', 'HUMAN', 'OWNER', 'TRAIN'),
        "blocked": {
            'TOKEN': 'SYNONYM_HIT:credential,signature',
        },
        "identity_basis": 'CLAIM_BOUNDARY.md, PREREGISTRATION.md, RESEARCH.md, THREAT_MODEL.md: Preregistration, claim boundary, research notes and threat model; protocol and governance prose with no executed behavior (closure); no optimizer or checkpoint (TRAIN closure).',
        "auditor_closure": 'Protocol and governance prose, with no executed behavior. ACTOR: CLAIM_BOUNDARY.md:40 and THREAT_MODEL.md:31; AGENT: PREREGISTRATION.md:19; HARDWARE: RESEARCH.md:58 names the operating system only; IDENTITY: CLAIM_BOUNDARY.md:38-40; ROLE: THREAT_MODEL.md:31 excludes authorization; TRAIN: no optimizer or checkpoint. Surprise: RESEARCH.md:7 pins a check dated 2026-08-24 while the freeze lineage changed on 2026-10-03 (PUBLIC_AUDIT.md:66-71).',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-trial-harness': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/baselines.py', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py', 'experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py', 'experiments/verifier_guided_sat/verifier_guided_sat/lm_backend.py', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py', 'experiments/verifier_guided_sat/verifier_guided_sat/independent_validation.py', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py', 'experiments/verifier_guided_sat/verifier_guided_sat/canonical.py', 'experiments/verifier_guided_sat/verifier_guided_sat/contracts.py'),
        "digest": 'sha256:4268e3f697e55d4102bb196a636c25e4efc9d0040904304aa9d51a55c9b4748c',
        "file_count": 12,
        "applies": (
        ),
        "dne": ('ARCH', 'EVENT', 'SIM'),
        "blocked": {
            'AGENT': 'PROCESS_LAUNCH:5',
            'BOT': 'PROCESS_LAUNCH:5',
            'HUMAN': 'SYNONYM_HIT:human,individual',
            'SPACE': 'SYNONYM_HIT:address,coordinate,location,network',
        },
        "identity_basis": 'In-process Arm A, B and C orchestration for one bound instance; ARCH, SIM, TRAIN and BOT are single pass with no state-transition loop, optimizer or feedback (harness.py:274-347); imports contain no ML or simulation module; EVENT has durations and no spatial coordinate (closure).',
        "auditor_closure": 'One call per arm at harness.py:95, 192; no actor, identity, role, owner or multi-step trajectory fields in harness.py:393-409, 421-437 or vstd_binding.py:58-99; ARCH, SIM, TRAIN and BOT: single pass (harness.py:274-347) with no state-transition loop, optimizer or feedback; imports contain no ML or simulation module; EVENT, SPACE and HARDWARE: durations only, with no spatial coordinate and no device or network module in the harness imports (harness.py:6-18); TOKEN: usage counters only (450-451). Hazards: the default CadicalBackend has no conflict budget (harness.py:60, 312; sat_backend.py:93-94); native verification runs in-process without a timeout (harness.py:145, 314), and the outer timeout is declared not implemented (27).',
        "effects": {'mapping_lookups': 4},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/harness.py:baselines:canonical_route', 'experiments/verifier_guided_sat/verifier_guided_sat/route.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_bytes', 'experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py:canonical:canonical_digest'),
    },
    'vstd-vgsat-vendored-license-policy': {
        "helpers": (),
        "digest": 'sha256:54f38416b829b17ec6484e927473dcb02517989070775d42c8cc8feb36ed798e',
        "file_count": 1,
        "applies": (
        ),
        "dne": ('AGENT', 'ARCH', 'BENCH', 'BOT', 'COLLECTIVE', 'DATA', 'ENV', 'GRAPH', 'HARDWARE', 'HARNESS', 'HYPER', 'IDENTITY', 'MODEL', 'RECEIPT', 'SIM', 'SPACE', 'TIME', 'TOKEN', 'VERIFIER'),
        "blocked": {
            'ACTOR': 'SYNONYM_HIT:person',
            'TRAIN': 'SYNONYM_HIT:fit',
        },
        "identity_basis": 'License text only (LICENSE:1-21); no code, imports, calls, devices, network or monetary effect (closure).',
        "auditor_closure": 'License text only (LICENSE:1-21); no code, imports, calls, devices, network or monetary effect.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": (),
    },
    'vstd-vgsat-verifier-contract-protocol': {
        "helpers": ('experiments/verifier_guided_sat/verifier_guided_sat/canonical.py', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py'),
        "digest": 'sha256:22e491d22763ba7d9d7140fe318294e36d0b4d2d0b4d376437699d1872a5bbe9',
        "file_count": 3,
        "applies": (
            ('ENV', 'contracts.py:38-49 declares the reproduction boundary (source digest), configuration, resource limits and trust roots', ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:38-49',)),
        ),
        "dne": ('AGENT', 'ARCH', 'BOT', 'COLLECTIVE', 'EVENT', 'HARNESS', 'MODEL', 'OWNER', 'RECEIPT', 'SIM', 'TOKEN', 'TRAIN'),
        "blocked": {
            'HUMAN': 'SYNONYM_HIT:human',
            'HYPER': 'SYNONYM_HIT:composite',
            'SPACE': 'SYNONYM_HIT:location',
        },
        "identity_basis": 'Typed records with no effects (contracts.py:12-98); the executing mechanism is external_verifiers.py; RECEIPT is a digest only with no execution or replay binding (closure).',
        "auditor_closure": 'Typed records with no effects (contracts.py:12-98); the executing mechanism is external_verifiers.py; to_dict shares nested dictionaries (64-66; low risk). RECEIPT is a digest only, with no execution or replay binding.',
        "effects": {},
        "physical_hits": 0,
        "monetary_hits": 0,
        "normalizers": ('experiments/verifier_guided_sat/verifier_guided_sat/contracts.py:canonical:canonical_digest', 'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py:canonical:canonical_digest'),
    },
}

OVERLAY_SOURCE_TOTALS = {"applies": 105, "dne": 27, "unresolved": 1418}
OVERLAY_TOTALS = {"applies": 57, "dne": 329}
OVERLAY_DOWNGRADE_TOTALS = {"dne": 381}
PRIOR_OVERLAY_DNE_CLAIMS = 710
EFFECTIVE_TOTALS = {"applies": 162, "dne": 356, "unresolved": 1032}


def _overlay_check(overlay: dict[str, dict[str, Any]] = BEHAVIOR_OVERLAY) -> None:
    """Fail closed unless the overlay touches only UNRESOLVED source cells."""

    rows = {row.object_id: row for row in EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS}
    if set(overlay) != set(rows):
        raise AssertionError("behavior overlay denominator differs")
    applies_total = 0
    dne_total = 0
    blocked_total = 0
    for object_id, entry in overlay.items():
        source = {question.kind: question.status for question in rows[object_id].questions}
        overlay_applies = [kind for kind, _reason, _cites in entry["applies"]]
        overlay_dne = list(entry["dne"])
        if len(set(overlay_applies)) != len(overlay_applies) or len(set(overlay_dne)) != len(overlay_dne):
            raise AssertionError(object_id + " overlay repeats a kind")
        if set(overlay_applies) & set(overlay_dne):
            raise AssertionError(object_id + " overlay both applies and excludes a kind")
        for kind in (*overlay_applies, *overlay_dne):
            if kind not in ORIGINAL_NON_OBJECT_KINDS:
                raise AssertionError(object_id + " overlay names an unknown kind")
            if source[kind] != UNRESOLVED:
                raise AssertionError(object_id + " overlay overrides source decision " + kind)
        for kind, reason, cites in entry["applies"]:
            if not reason.strip() or not cites:
                raise AssertionError(object_id + " overlay applies without reason or citation")
        if overlay_dne and not entry["auditor_closure"].strip():
            raise AssertionError(object_id + " overlay excludes without closure text")
        if overlay_dne and not str(entry.get("identity_basis", "")).strip():
            raise AssertionError(object_id + " overlay excludes without identity basis")
        blocked = entry["blocked"]
        unresolved_kinds = {kind for kind, status in source.items() if status == UNRESOLVED}
        if set(blocked) & set(overlay_dne) or not set(blocked) <= unresolved_kinds:
            raise AssertionError(object_id + " overlay blocker names a retained or source-decided kind")
        if any(not isinstance(code, str) or not code.strip() for code in blocked.values()):
            raise AssertionError(object_id + " overlay blocker lacks an exact code")
        applies_total += len(overlay_applies)
        dne_total += len(overlay_dne)
        blocked_total += len(blocked)
    if (applies_total, dne_total) != (OVERLAY_TOTALS["applies"], OVERLAY_TOTALS["dne"]):
        raise AssertionError("behavior overlay decision denominator differs")
    if (dne_total + blocked_total, blocked_total) != (
        PRIOR_OVERLAY_DNE_CLAIMS,
        OVERLAY_DOWNGRADE_TOTALS["dne"],
    ):
        raise AssertionError("behavior overlay downgrade denominator differs")
    source_counts = (
        sum(question.status == APPLIES for row in rows.values() for question in row.questions),
        sum(question.status == DOES_NOT_APPLY for row in rows.values() for question in row.questions),
        sum(question.status == UNRESOLVED for row in rows.values() for question in row.questions),
    )
    if source_counts != (
        OVERLAY_SOURCE_TOTALS["applies"],
        OVERLAY_SOURCE_TOTALS["dne"],
        OVERLAY_SOURCE_TOTALS["unresolved"],
    ):
        raise AssertionError("source decision denominator differs")
    effective = (
        source_counts[0] + applies_total,
        source_counts[1] + dne_total,
        source_counts[2] - applies_total - dne_total,
    )
    if effective != (
        EFFECTIVE_TOTALS["applies"],
        EFFECTIVE_TOTALS["dne"],
        EFFECTIVE_TOTALS["unresolved"],
    ):
        raise AssertionError("effective decision denominator differs")


_overlay_check()


# Previously enrolled source answers can enter a source-only partition on repeat
# migration. Reproduce their exact evidence closures before retaining them.
_RETAINED_BEHAVIOR_CLOSURES = {
    'vstd-bounded-completeness-verifier': (('DATA', 'RECEIPT'), (
        'src/verifier/interoperability/bounded_completeness.py',
        'src/verifier/interoperability/source_grounding.py',
    )),
    'vstd-global-cycle-verifier': (('RECEIPT', 'TIME'), (
        'src/verifier/interoperability/__init__.py',
        'src/verifier/interoperability/global_cycle_assessment.py',
        'src/verifier/interoperability/relation_boundary.py',
        'src/verifier/interoperability/source_grounding.py',
    )),
    'vstd-graph-topology-verifier': (('TIME',), (
        'src/verifier/data/__init__.py',
        'src/verifier/data/models.py',
        'src/verifier/interoperability/graph_topology.py',
    )),
    'vstd-hardware-evidence-records': (('ENV', 'EVENT', 'HARDWARE', 'TIME'), (
        'src/verifier/hardware/canonical.py',
        'src/verifier/hardware/models.py',
        'src/verifier/hardware/schema.py',
    )),
    'vstd-proposition-transfer-verifier': (('DATA',), (
        'src/verifier/core/signature_keys.py',
        'src/verifier/interoperability/network.py',
        'src/verifier/interoperability/proposition_transfer.py',
    )),
    'vstd-relation-boundary-verifier': (('DATA',), (
        'src/verifier/interoperability/relation_boundary.py',
        'src/verifier/interoperability/source_grounding.py',
    )),
    'vstd-runtime-authority-correspondence': (('EVENT', 'RECEIPT'), (
        'src/verifier/core/signature_keys.py',
        'src/verifier/interoperability/deriver_self_status.py',
        'src/verifier/interoperability/network.py',
        'src/verifier/interoperability/runtime_authority_correspondence.py',
    )),
    'vstd-selected-digest-verifier': (('RECEIPT',), (
        'src/verifier/core/certificate.py',
        'src/verifier/core/evidence.py',
        'src/verifier/core/geometry.py',
        'src/verifier/core/geometry_io.py',
        'src/verifier/core/receipt.py',
        'src/verifier/interoperability/catalog.py',
        'src/verifier/interoperability/control_surface.py',
        'src/verifier/interoperability/selected_execution.py',
        'src/verifier/interoperability/storage.py',
    )),
    'vstd-source-grounding-verifier': (('RECEIPT',), (
        'src/verifier/interoperability/source_grounding.py',
    )),
    'vstd-typed-formation-receipt': (('VERIFIER',), (
        'src/verifier/core/signature_keys.py',
        'src/verifier/interoperability/formation_checker.py',
        'src/verifier/interoperability/formation_receipt.py',
        'src/verifier/interoperability/formation_storage.py',
        'src/verifier/interoperability/formation_wire.py',
        'src/verifier/interoperability/network.py',
    )),
    'vstd-untraversability-verifier': (('HYPER', 'TIME'), (
        'src/verifier/core/certificate.py',
        'src/verifier/core/evidence.py',
        'src/verifier/data/__init__.py',
        'src/verifier/data/models.py',
        'src/verifier/interoperability/graph_topology.py',
        'src/verifier/interoperability/untraversable.py',
    )),
    'vstd-vgsat-environment-declarations': (('HARDWARE',), (
        'experiments/verifier_guided_sat/.gitignore',
        'experiments/verifier_guided_sat/requirements-experiment.txt',
        'experiments/verifier_guided_sat/selected-tools.lock',
    )),
    'vstd-vgsat-freeze-ledger': (('ENV',), (
        'experiments/verifier_guided_sat/freeze-lineage.json',
        'experiments/verifier_guided_sat/freeze-manifest.json',
        'experiments/verifier_guided_sat/verifier_guided_sat/canonical.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/contracts.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/freeze.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/route.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py',
    )),
    'vstd-vgsat-independent-record-validator': (('RECEIPT',), (
        'experiments/verifier_guided_sat/verifier_guided_sat/canonical.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/contracts.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/independent_validation.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/route.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py',
    )),
    'vstd-vgsat-native-verifier-adapters': (('GRAPH', 'TIME'), (
        'experiments/verifier_guided_sat/AlgoTuneTasks/__init__.py',
        'experiments/verifier_guided_sat/AlgoTuneTasks/base.py',
        'experiments/verifier_guided_sat/vendor/algotune/graph_isomorphism/graph_isomorphism.py',
        'experiments/verifier_guided_sat/vendor/algotune/integer_factorization/integer_factorization.py',
        'experiments/verifier_guided_sat/vendor/algotune/stable_matching/stable_matching.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/canonical.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/contracts.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py',
    )),
    'vstd-vgsat-public-result-records': (('ENV', 'HARDWARE'), (
        'experiments/verifier_guided_sat/PUBLIC_AUDIT.md',
        'experiments/verifier_guided_sat/PUBLIC_RESULT.md',
        'experiments/verifier_guided_sat/results/baseline.json.gz',
        'experiments/verifier_guided_sat/results/live-blocked.json',
    )),
    'vstd-vgsat-reserve-verifiers': (('TIME',), (
        'experiments/verifier_guided_sat/verifier_guided_sat/canonical.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/contracts.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/reserve_verifiers.py',
    )),
    'vstd-vgsat-sat-backend': (('ENV',), (
        'experiments/verifier_guided_sat/verifier_guided_sat/canonical.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/route.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py',
    )),
    'vstd-vgsat-verifier-contract-protocol': (('ENV',), (
        'experiments/verifier_guided_sat/verifier_guided_sat/canonical.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/contracts.py',
        'experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py',
    )),
}


def retained_behavior_answers(root: Path, rows: Mapping[str, dict], files: Mapping[str, str]) -> dict:
    from verifier.runtime.package_source_profile_carry import _read_review_source

    selected_root = Path(root).resolve(strict=True)
    retained = {}
    audits = {row.object_id: row for row in EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS}
    for owner, (enrolled_kinds, paths) in _RETAINED_BEHAVIOR_CLOSURES.items():
        if owner not in rows:
            continue
        classification = rows[owner]["classification"]
        entry = BEHAVIOR_OVERLAY[owner]
        selected = [(kind, reason) for kind, reason, _cites in entry["applies"]
                    if kind in enrolled_kinds and classification.get(kind, {}).get("status") == APPLIES]
        if not selected:
            continue
        digests = {path: "sha256:" + sha256(_read_review_source(selected_root, path)).hexdigest()
                   for path in paths}
        if (_canonical_digest(list(digests.items())) != entry["digest"]
                or any(files.get(path) != digest for path, digest in digests.items())):
            raise ValueError("EXPERIMENTS_HARDWARE_RETAINED_SOURCE_DIFFERS:" + owner)
        owned_paths = sorted(audits[owner].expected_owned_paths)
        for kind, reason in selected:
            evidence = [{"path": path, "sha256": digests[path]} for path in owned_paths]
            prior = classification[kind]
            expected = {"status": APPLIES, "reason": "Behavior overlay APPLIES: " + reason, "evidence": evidence}
            if (owner, kind) == ("vstd-runtime-authority-correspondence", "EVENT"):
                historical = {**expected, "reason": (
                    "Line-verified source APPLIES: interoperability/runtime_authority_correspondence.py:452-510 "
                    "defines typed ordered TraceEvent records (sequence, event_id, event_type, actor_scope, "
                    "action) and RuntimeTrace (verifier-runtime-authority-trace-1) checked in receipt replay. "
                    "Role applicability only."
                )}
                if prior == historical:
                    expected = historical
            if prior != expected:
                raise ValueError("EXPERIMENTS_HARDWARE_RETAINED_ANSWER_DIFFERS:" + owner + ":" + kind)
            retained[owner, kind] = expected
    return retained


def effective_review_document(
    overlay: dict[str, dict[str, Any]] = BEHAVIOR_OVERLAY,
) -> dict[str, dict[str, str]]:
    """Return statuses after the overlay, computed only after full validation."""

    _overlay_check(overlay)
    result: dict[str, dict[str, str]] = {}
    for row in EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS:
        entry = overlay[row.object_id]
        decided = {kind: APPLIES for kind, _reason, _cites in entry["applies"]}
        decided.update({kind: DOES_NOT_APPLY for kind in entry["dne"]})
        result[row.object_id] = {
            question.kind: (
                decided.get(question.kind, question.status)
                if question.status == UNRESOLVED
                else question.status
            )
            for question in row.questions
        }
    return result


def _spec_source_coordinate_digest(spec: SemanticOwnershipSpec) -> str:
    return _source_coordinate_digest(
        spec.object_id,
        spec.primary_kind,
        tuple(spec.owned_paths),
        spec.representation_role,
        spec.necessity_reason,
        spec.consequence_boundary,
        tuple(spec.specializations),
        tuple(
            (decision.kind, decision.status, decision.reason)
            for decision in spec.root_role_decisions
        ),
    )


def validate_source_partition(
    specs: Iterable[SemanticOwnershipSpec],
) -> tuple[SemanticOwnershipSpec, ...]:
    """Bind literal reviews to the exact experiments and hardware partitions."""

    selected = tuple(sorted(tuple(specs), key=lambda spec: spec.object_id))
    if (
        any(type(spec) is not SemanticOwnershipSpec for spec in selected)
        or len({spec.object_id for spec in selected}) != len(selected)
    ):
        raise ValueError("EXPERIMENTS_HARDWARE_SOURCE_PARTITION_INVALID")
    audits = {
        row.object_id: row for row in EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS
    }
    source = {spec.object_id: spec for spec in selected}
    if set(source) != set(audits):
        raise ValueError("EXPERIMENTS_HARDWARE_SOURCE_DENOMINATOR_DRIFT")
    for object_id, row in audits.items():
        spec = source[object_id]
        if spec.primary_kind != row.expected_primary:
            raise ValueError(
                "EXPERIMENTS_HARDWARE_SOURCE_PRIMARY_DRIFT:" + object_id
            )
        if tuple(spec.owned_paths) != row.expected_owned_paths:
            raise ValueError(
                "EXPERIMENTS_HARDWARE_SOURCE_PATH_DRIFT:" + object_id
            )
        source_applies = set()
        if spec.primary_kind in ORIGINAL_NON_OBJECT_KINDS:
            source_applies.add(spec.primary_kind)
        source_applies.update(
            kind
            for kind in spec.specializations
            if kind in ORIGINAL_NON_OBJECT_KINDS
        )
        source_dne = {
            decision.kind
            for decision in spec.root_role_decisions
            if decision.kind in ORIGINAL_NON_OBJECT_KINDS
            and decision.status == DOES_NOT_APPLY
        }
        source_applies.update(
            decision.kind
            for decision in spec.root_role_decisions
            if decision.kind in ORIGINAL_NON_OBJECT_KINDS
            and decision.status == APPLIES
        )
        if source_applies & source_dne:
            raise ValueError(
                "EXPERIMENTS_HARDWARE_SOURCE_ROLE_CONFLICT:" + object_id
            )
        if _spec_source_coordinate_digest(spec) != row.expected_source_coordinate_digest:
            raise ValueError(
                "EXPERIMENTS_HARDWARE_SOURCE_COORDINATE_DRIFT:" + object_id
            )
        review = {question.kind: question for question in row.questions}
        if set(review) != set(ORIGINAL_NON_OBJECT_KINDS):
            raise ValueError(
                "EXPERIMENTS_HARDWARE_REVIEW_DENOMINATOR_DRIFT:" + object_id
            )
        review_applies = {
            kind for kind, question in review.items() if question.status == APPLIES
        }
        review_dne = {
            kind
            for kind, question in review.items()
            if question.status == DOES_NOT_APPLY
        }
        if review_applies != source_applies or review_dne != source_dne:
            raise ValueError(
                "EXPERIMENTS_HARDWARE_ACCUMULATED_ROLE_DRIFT:" + object_id
            )
    return selected


def current_source_partition() -> tuple[SemanticOwnershipSpec, ...]:
    """Read the two imported ownership partitions at their current coordinate."""

    from verifier.runtime.package_semantic_ownership_experiments import (
        EXPERIMENT_OWNERSHIP_SPECS,
    )
    from verifier.runtime.package_semantic_ownership_hardware_interop import (
        HARDWARE_INTEROP_OWNERSHIP_SPECS,
    )

    return tuple(
        sorted(
            (*EXPERIMENT_OWNERSHIP_SPECS, *HARDWARE_INTEROP_OWNERSHIP_SPECS),
            key=lambda spec: spec.object_id,
        )
    )


def _catalog_check() -> None:
    rows = EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS
    if len(rows) != 62 or len({row.object_id for row in rows}) != 62:
        raise AssertionError("experiments/hardware object denominator differs")
    profile_ids = {
        assignment.object_id
        for assignment in EXPERIMENTS_HARDWARE_PARTIAL_PROFILE.assignments
    }
    applies = 0
    exclusions = 0
    unresolved = 0
    for row in rows:
        if tuple(question.kind for question in row.questions) != (
            ORIGINAL_NON_OBJECT_KINDS
        ):
            raise AssertionError(row.object_id + " kind denominator differs")
        decided = tuple(
            question.kind
            for question in row.questions
            if question.status in {APPLIES, DOES_NOT_APPLY}
        )
        if bool(decided) != (row.object_id in profile_ids):
            raise AssertionError(row.object_id + " profile membership differs")
        if any(not question.reason.strip() for question in row.questions):
            raise AssertionError(row.object_id + " contains a blank reason")
        applies += sum(question.status == APPLIES for question in row.questions)
        exclusions += sum(
            question.status == DOES_NOT_APPLY for question in row.questions
        )
        unresolved += sum(
            question.status == UNRESOLVED for question in row.questions
        )
    if (applies, exclusions, unresolved) != (105, 27, 1418):
        raise AssertionError("experiments/hardware decision denominator differs")


_catalog_check()



_EXPERIMENT_CATALOG_OWNER = "vstd-experiment-catalog-records"
_EXPERIMENT_CATALOG_PAYLOAD = {
    "representation_role":
        "Repository experiment navigation, declared study state and interpretation boundary.",
}
_EXPERIMENT_CATALOG_OWNED = {
    "experiments/INDEX.md":
        "sha256:81ecb3d62498a260912e823715267bf664b8b471e32676f15a85be80263fdf4c",
    "experiments/README.md":
        "sha256:990dd33e7fe677e5de843a6eed05dd1407b21d5b58390b353576557b2cc177c4",
}
_EXPERIMENT_CATALOG_READERS = {
    "scripts/build_experiment_index.py":
        "sha256:b78a94d304bdcbf81c44cb7d53052737e53ed689a2134add32aa6bf7a0d81f16",
    "scripts/check_presentation.py":
        "sha256:9793d4e474acc9c639c44df3ce42680b630c96acc8caca8aff637cbcac02c85e",
    "src/verifier/experimental_workflow/__init__.py":
        "sha256:64c8cca74260dfdff96d387ddd2307f6ca4c65eb3695da74671ba18f3fdecbaf",
    "src/verifier/experimental_workflow/profile.py":
        "sha256:b589aa99a59ae8f24ba333fd363e8f13ed1bfc2e27a58ba10f41f081ef6e68d8",
    "src/verifier/experimental_workflow/schema.py":
        "sha256:bea43e83599fc772578ce7dc8a906bbc958c66ebe86d471621895cb4ec6aa353",
}
_EXPERIMENT_CATALOG_BEHAVIOR = (
    "sha256:21674642cc495876c6ec9eaf44ccd6ec419a67cb2e784f879d94bb85beab107f"
)
_EXPERIMENT_CATALOG_BASE = (
    "sha256:cdfbc2c7d6e2e9ea8bc2521692629580ea47da0cb65335844755fc30bdccddff"
)
_EXPERIMENT_CATALOG_REASON_SCOPE = (
    "sha256:4ccfcd79e46b02757abc576d0e29226e8badad63c3e0b978f0bf4b6267be0da6"
)
_EXPERIMENT_CATALOG_KIND_BOUNDARIES = {
    "AGENT": (
        "The navigation table describes studies and defines no autonomous trajectory or decisions governed by an execution harness."
    ),
    "BENCH": (
        "The rows contain study metadata and manifest links. They define no problems, oracles, scoring or evaluation budgets."
    ),
    "COLLECTIVE": (
        "Neither document defines a collective membership, quorum or decision procedure."
    ),
    "GRAPH": (
        "The links point to study manifests. The represented subject is navigation and study state. No vertices, edge semantics or graph closure are declared here."
    ),
    "HARNESS": (
        "The example shell command asks an independently owned generator to check the index. These documents implement no execution scaffold, tools or transcript."
    ),
    "HUMAN": (
        "These documents neither identify a living-person root nor establish human eligibility or accountability."
    ),
    "HYPER": (
        "The navigation table declares no directed composite operands, absorbed roles or inherited ceilings."
    ),
    "IDENTITY": (
        "The manifest names identify documents. They do not bind a bearer to a role, occupancy or lifecycle."
    ),
    "MODEL": (
        "The documents provide no trained weights, parameter artifacts or forward model execution."
    ),
    "OWNER": (
        "Recorded experiment state and linked publications establish no actor-to-held-object relation, rights or duties."
    ),
    "ROLE": (
        "Neither the Markdown index nor its guidance establishes an authority-bearing bearer class, occupancy or permissions."
    ),
    "SIM": (
        "The documents describe study questions and provide no generative state transition mechanism, channels or model-relative causal execution."
    ),
    "TOKEN": (
        "The linked digests identify manifest bytes. They provide no token issuance, holding, lease or transfer semantics."
    ),
    "TRAIN": (
        "The navigation records provide no training run, optimizer updates, checkpoints or replay configuration."
    ),
}


def experiment_catalog_documentary_selected(rows: Mapping[str, Mapping[str, Any]]) -> bool:
    """Detect any attempted enrollment of the exact documentary contribution."""
    owner = rows.get(_EXPERIMENT_CATALOG_OWNER, {})
    classifications = owner.get("classification", {})
    return any(classifications.get(kind, {}).get("status") == DOES_NOT_APPLY
               for kind in _EXPERIMENT_CATALOG_KIND_BOUNDARIES)


def _experiment_catalog_bytes(root: Path, files: Mapping[str, str]) -> list[dict[str, Any]]:
    """See the complete owned corpus and the independently owned index readers."""
    captured = []
    for path, digest in {**_EXPERIMENT_CATALOG_OWNED, **_EXPERIMENT_CATALOG_READERS}.items():
        candidate = root / path
        if files.get(path) != digest or candidate.resolve(strict=True) != candidate or not candidate.is_file():
            raise ValueError("EXPERIMENT_CATALOG_SOURCE_DIFFERS:" + path)
        raw = candidate.read_bytes()
        if "sha256:" + sha256(raw).hexdigest() != digest:
            raise ValueError("EXPERIMENT_CATALOG_SOURCE_DIFFERS:" + path)
        if path in _EXPERIMENT_CATALOG_OWNED:
            captured.append({"path": path, "sha256": digest, "size": len(raw)})
    return captured


def _require_current_experiment_catalog_cells(
    rows: Mapping[str, Mapping[str, Any]],
    compiled: Mapping[str, Mapping[str, Any]],
) -> None:
    """An enrolled predecessor must carry all exact compiled answers."""
    from verifier.runtime.namespace_consequences import compiled_classification_reason

    opening = rows[_EXPERIMENT_CATALOG_OWNER]["classification"]
    for kind, decision in compiled.items():
        compact = {**decision, "reason": compiled_classification_reason(decision["status"], decision["reason"])}
        if opening.get(kind) not in (decision, compact):
            raise ValueError("EXPERIMENT_CATALOG_COMPILED_DECISION_DIFFERS:" + kind)


def select_experiment_catalog_documentary_contribution(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    previous: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    consequence_graph: dict[str, Any],
    reason_selection: Any,
    *,
    requested: bool,
    current_source_profile: bool,
) -> dict[str, dict[str, Any]]:
    """Select an explicit enrollment or reproduce an exact enrolled predecessor."""
    retained = experiment_catalog_documentary_selected(previous)
    if not (requested or retained):
        return {}
    if not current_source_profile:
        raise ValueError("EXPERIMENT_CATALOG_REVIEW_AND_SOURCE_PROFILE_REQUIRED")
    contribution = compile_experiment_catalog_documentary(
        root, rows, files, consequence_graph, reason_selection,
    )
    if retained:
        _require_current_experiment_catalog_cells(previous, contribution)
    return contribution


def compile_experiment_catalog_documentary(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    consequence_graph: dict[str, Any],
    reason_selection: Any,
) -> dict[str, dict[str, Any]]:
    """Compile only the exact original-kind documentary contribution over the owned index."""
    from verifier.runtime import namespace_admission, namespace_classification
    from verifier.runtime import namespace_consequences, namespace_contracts, namespace_discovery
    from verifier.runtime.core_obligation_union import value_digest
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = _EXPERIMENT_CATALOG_OWNER
    roles = frozenset(_EXPERIMENT_CATALOG_KIND_BOUNDARIES)
    opening_row = rows.get(owner)
    surfaces = ["file:" + path for path in _EXPERIMENT_CATALOG_OWNED]
    if (type(opening_row) is not dict or opening_row.get("object_id") != owner
            or opening_row.get("kind") != "DATA" or opening_row.get("specializations") != ["POLICY"]
            or opening_row.get("surfaces") != surfaces or opening_row.get("operands") != {}
            or opening_row.get("payload") != _EXPERIMENT_CATALOG_PAYLOAD
            or any(surface in row.get("surfaces", ()) for key, row in rows.items()
                   if key != owner for surface in surfaces)):
        raise ValueError("EXPERIMENT_CATALOG_OWNER_DIFFERS")
    opening = opening_row["classification"]
    if any(opening.get(kind, {}).get("status") != APPLIES for kind in ("DATA", "POLICY")):
        raise ValueError("EXPERIMENT_CATALOG_POSITIVE_ROLE_DIFFERS")
    selected = experiment_catalog_documentary_selected(rows)
    if (selected and any(opening.get(kind, {}).get("status") != DOES_NOT_APPLY for kind in roles)
            or not selected and any(opening.get(kind, {}).get("status") != "UNRESOLVED"
                                    or opening[kind].get("evidence") != [] for kind in roles)):
        raise ValueError("EXPERIMENT_CATALOG_OPENING_CELLS_DIFFERS")
    historical = BEHAVIOR_OVERLAY[owner]
    base = EXPERIMENTS_HARDWARE_PARTIAL_PROFILE
    if (value_digest(historical) != _EXPERIMENT_CATALOG_BEHAVIOR
            or frozenset(historical["dne"]) != roles or base.canonical_digest != _EXPERIMENT_CATALOG_BASE):
        raise ValueError("EXPERIMENT_CATALOG_REVIEW_AUTHORITY_DIFFERS")

    selected_root = Path(root).resolve(strict=True)
    anchors = _experiment_catalog_bytes(selected_root, files)
    if reason_selection is None:
        raise ValueError("EXPERIMENT_CATALOG_REASON_SELECTION_REQUIRED")
    claims = sorted((decision for decision in reason_selection.classification_decisions
                     if decision["object_id"] == owner and decision["object_kind"] in roles),
                    key=lambda decision: decision["object_kind"])
    demands = sorted((decision for decision in reason_selection.obligation_decisions
                      if decision["object_id"] == owner
                      and decision["coordinate"].split("-", 1)[0] in roles
                      and re.search(r"-[123]\.[0-9]+$", decision["coordinate"])),
                     key=lambda decision: decision["coordinate"])
    ledger_path = selected_root / "reasons.vstd"
    ledger_digest = reason_selection.authority["sha256"]
    if (len(claims) != 14 or len(demands) != 64
            or value_digest({"claims": claims, "demands": demands}) != _EXPERIMENT_CATALOG_REASON_SCOPE
            or "sha256:" + sha256(ledger_path.read_bytes()).hexdigest() != ledger_digest):
        raise ValueError("EXPERIMENT_CATALOG_REASON_SCOPE_DIFFERS")

    census = {"files": anchors}
    observed = namespace_discovery._discover_census(
        selected_root, {**census, "census_digest": value_digest(census)},
    )
    if (observed["gaps"] or observed["source_import_bindings"] or observed["export_bindings"]
            or {entry["surface_id"] for entry in observed["surfaces"]} != set(surfaces)
            or any(roles.intersection(entry["source_kinds"] + entry["hints"])
                   for entry in observed["surfaces"])):
        raise ValueError("EXPERIMENT_CATALOG_DISCOVERY_DIFFERS")
    namespace_consequences.validate_graph(consequence_graph, set(rows))
    graph = namespace_consequences.derive_consequences(
        list(rows.values()), namespace_contracts.namespace_registry(), observed, consequence_graph,
    )
    if (roles.intersection(graph["required_kinds"].get(owner, ()))
            or any(owner in (edge["source"], edge["target"]) for edge in consequence_graph["edges"])
            or any(fact["object_id"] == owner for fact in consequence_graph["effects"])):
        raise ValueError("EXPERIMENT_CATALOG_CONSEQUENCE_BOUNDARY_DIFFERS")

    original, = (assignment for assignment in base.assignments if assignment.object_id == owner)
    profile = seal_profile(
        "verifier-experiment-catalog-documentary-role-review", 1,
        "Exact experiment-catalog source classification. No native obligation fulfillment or authority is established.",
        (OriginalKindAssignment(
            owner, original.expected_primary, original.expected_owned_paths,
            original.expected_owned_path_set_digest, original.scope_reason,
            tuple(sorted((
                *original.decisions,
                *(OriginalKindDecision(kind, DOES_NOT_APPLY, reason)
                  for kind, reason in _EXPERIMENT_CATALOG_KIND_BOUNDARIES.items()),
            ), key=lambda decision: decision.kind)),
        ),),
    )
    compact = namespace_consequences.compiled_classification_reason
    compiled = apply_original_kind_profile(
        selected_root, {owner: opening_row}, dict(_EXPERIMENT_CATALOG_OWNED), profile,
        source_applies={owner: ("DATA",)}, selected_object_ids=(owner,),
    )[owner]["classification"]
    context = namespace_classification.refutation_context(
        observed, value_digest(namespace_admission.mechanism_binding()), root=selected_root,
    )
    contribution = {}
    for kind in sorted(roles):
        decision = compiled[kind]
        projected = {**decision, "reason": compact(decision["status"], decision["reason"])}
        verdict = namespace_classification._non_applicability_verdict(
            owner, kind, projected, set(_EXPERIMENT_CATALOG_OWNED), context,
        )
        if (verdict.status != namespace_classification.DOCUMENTED
                or verdict.code != namespace_classification.DOCUMENTED_CODE or verdict.receipt is None):
            raise ValueError("EXPERIMENT_CATALOG_DOCUMENTARY_CLOSURE_UNAVAILABLE:" + kind)
        contribution[kind] = decision
    if selected:
        _require_current_experiment_catalog_cells(rows, contribution)

    if (_experiment_catalog_bytes(selected_root, files) != anchors
            or "sha256:" + sha256(ledger_path.read_bytes()).hexdigest() != ledger_digest):
        raise ValueError("EXPERIMENT_CATALOG_CLOSING_DRIFT")
    return contribution


_GRAPH_TOPOLOGY_OWNER = "vstd-graph-topology-verifier"
_GRAPH_TOPOLOGY_MODEL_OWNER = "vstd-provenance-hypergraph-ledger"
_GRAPH_TOPOLOGY_SOURCE = "src/verifier/interoperability/graph_topology.py"
_GRAPH_TOPOLOGY_MODEL = "src/verifier/data/models.py"
_GRAPH_TOPOLOGY_FILES = {
    _GRAPH_TOPOLOGY_SOURCE:
        "sha256:36a6575605feda228a40cf6adaaf2ae75874a1421a2754ee3dd1e4f61cf8d1a0",
    _GRAPH_TOPOLOGY_MODEL:
        "sha256:9c0b542a6df0ffac8f707b8542ec8c0c8fc76366b4de64da2fe5d98ebd18b47e",
}
_GRAPH_TOPOLOGY_OWNER_IDENTITIES = (
    (
        _GRAPH_TOPOLOGY_OWNER, _GRAPH_TOPOLOGY_SOURCE,
        "sha256:04f3b3562e066a3241e4630d7b97f365d11cbbf567a9e3a89c8367994bfa6f08",
    ),
    (
        _GRAPH_TOPOLOGY_MODEL_OWNER, _GRAPH_TOPOLOGY_MODEL,
        "sha256:c0e5b6da1a0bc3ed07386e3f1b6ca1119d79969623402a43c611143975598189",
    ),
)
_GRAPH_TOPOLOGY_REASON_SCOPE = (
    "sha256:e55c4745b851f50e0df14fb63f2437c6146d2e82ea421938898b4e9f23945562"
)
_GRAPH_TOPOLOGY_REASON_WINDOWS = {
    'tier0-graph-vstd-graph-topology-verifier-3c076207a6b5': 'sha256:ed4a2dac8804b4509817e95cbb9ec3606573291dcc3ade0381915e05f72b2759',
    'tier1-obligation-ffd8a11ccd969d050fdc': 'sha256:a8c058d0cbffb64cbbda5ab3f9f275ca4c2e36ff0ca81da78387aa9b61147501',
    'tier2-obligation-85d4a6efe0a6ecabe7b8': 'sha256:0d93bd65aa81ba41b307d395b5b93ae1bf847b0a5cac81cf05e0c9cdc51ba682',
    'tier3-obligation-d97e4816f65615f7caaa': 'sha256:a30e1820f4884891734efd56cf5f7e55a96dca8978d0b4f4d564dd8d290cceff',
    'graph-topology-source-route-8cb29a640714a90d8152': 'sha256:1f3ac0c7166b0bfce952aba943452171a758a95cedb84cbf5a40052935ecf594',
    'graph-topology-source-route-2fc10dd6f956e981466e': 'sha256:f064e99baf165634da1e936917db3e23e82f705ab43c907827273a754d0a2533',
    'graph-topology-source-route-48553e12811842c3b565': 'sha256:c104d6b8064453e1bcfb6eba8eadcf6cf9ab2de30ef9946d04f43c45e7fffa99',
}
_GRAPH_TOPOLOGY_BOUNDARY = (
    "The owned analyzer computes bounded directed incidence over an exact supplied "
    "provenance hypergraph using a separately owned and byte-pinned data model. "
    "This scoped source-role review establishes neither the truth of supplied graph "
    "or payload claims nor native graph conformance, effects, release, or authority."
)


def graph_topology_source_selected(rows: Mapping[str, Mapping[str, Any]]) -> bool:
    """Detect an attempted GRAPH enrollment for this exact analyzer."""
    answer = rows.get(_GRAPH_TOPOLOGY_OWNER, {}).get("classification", {}).get("GRAPH")
    return isinstance(answer, dict) and answer.get("status") == APPLIES


def select_graph_topology_source_contribution(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    previous: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    namespace: Mapping[str, Any],
    reason_selection: Any,
    *,
    requested: bool,
    current_source_profile: bool,
) -> dict[str, dict[str, Any]]:
    """Compile explicit enrollment or reproduce the exact retained answer."""
    retained = graph_topology_source_selected(previous)
    if not (requested or retained):
        return {}
    if not current_source_profile:
        raise ValueError("GRAPH_TOPOLOGY_REVIEW_AND_SOURCE_PROFILE_REQUIRED")
    compiled = compile_graph_topology_source(root, rows, files, namespace, reason_selection)
    if retained:
        _require_current_graph_topology_source(previous, compiled)
    return {"GRAPH": compiled}


def _require_current_graph_topology_source(
    rows: Mapping[str, Mapping[str, Any]],
    compiled: dict[str, Any],
) -> None:
    from verifier.runtime.namespace_consequences import compiled_classification_reason

    compact = {**compiled, "reason": compiled_classification_reason(APPLIES, compiled["reason"])}
    answer = rows[_GRAPH_TOPOLOGY_OWNER]["classification"].get("GRAPH")
    if answer not in (compiled, compact):
        raise ValueError("GRAPH_TOPOLOGY_RETAINED_CELL_DIFFERS")


def _graph_topology_source_bytes(root: Path, files: Mapping[str, str]) -> dict[str, bytes]:
    from verifier.runtime.package_source_profile_carry import _read_review_source

    captured = {}
    for path, expected in _GRAPH_TOPOLOGY_FILES.items():
        if files.get(path) != expected:
            raise ValueError("GRAPH_TOPOLOGY_CENSUS_PIN_DIFFERS:" + path)
        raw = _read_review_source(root, path)
        if "sha256:" + sha256(raw).hexdigest() != expected:
            raise ValueError("GRAPH_TOPOLOGY_PHYSICAL_SOURCE_DIFFERS:" + path)
        captured[path] = raw
    return captured


def _require_graph_topology_reason_scope(root: Path, reason_selection: Any) -> None:
    from verifier.runtime.core_obligation_union import value_digest
    from verifier.runtime.package_source_profile_carry import _read_review_regular
    from verifier.runtime.tier_zero_reasoning.integration import RootReasonSelection

    if type(reason_selection) is not RootReasonSelection:
        raise ValueError("GRAPH_TOPOLOGY_SOLE_REASON_SELECTION_REQUIRED")
    authority = reason_selection.authority
    ledger = root / "reasons.vstd"
    if (authority.get("path") != "reasons.vstd"
            or authority.get("authored_input_count") != 1
            or authority.get("only_authored_reason_input") is not True
            or ledger.resolve(strict=True) != ledger):
        raise ValueError("GRAPH_TOPOLOGY_SOLE_REASON_AUTHORITY_DIFFERS")
    raw = _read_review_regular(ledger, root=root, limit=64 * 1024 * 1024,
                               target=root / "objects.vstd")
    if authority.get("sha256") != "sha256:" + sha256(raw).hexdigest():
        raise ValueError("GRAPH_TOPOLOGY_SOLE_REASON_AUTHORITY_DIFFERS")
    claims = [row for row in reason_selection.classification_decisions
              if (row["object_id"], row["object_kind"]) == (_GRAPH_TOPOLOGY_OWNER, "GRAPH")]
    demands = [row for row in reason_selection.obligation_decisions
               if row["object_id"] == _GRAPH_TOPOLOGY_OWNER and row["coordinate"].startswith("GRAPH-")
               and not row["coordinate"].startswith("GRAPH-4.")]
    if (len(claims) != 1 or len(demands) != 6
            or value_digest({"claims": claims, "demands": sorted(
                demands, key=lambda item: item["coordinate"],
            )}) != _GRAPH_TOPOLOGY_REASON_SCOPE):
        raise ValueError("GRAPH_TOPOLOGY_AUTHORED_REASON_SCOPE_DIFFERS")
    # The ordinary selector validates the full ledger. Bind the seven selected
    # records independently to physical windows, so a supplied selection object
    # cannot insert review authority that the current bytes do not contain.
    for identifier, expected in _GRAPH_TOPOLOGY_REASON_WINDOWS.items():
        header = b"\nreason " + identifier.encode("ascii") + b"\n"
        if raw.count(header) != 1:
            raise ValueError("GRAPH_TOPOLOGY_PHYSICAL_REASON_WINDOW_DIFFERS:" + identifier)
        _, _, tail = raw.partition(header)
        body, _, _ = tail.partition(b"\n\n")
        window = header[1:] + body.rstrip(b"\n") + b"\n"
        if "sha256:" + sha256(window).hexdigest() != expected:
            raise ValueError("GRAPH_TOPOLOGY_PHYSICAL_REASON_WINDOW_DIFFERS:" + identifier)


def compile_graph_topology_source(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    namespace: Mapping[str, Any],
    reason_selection: Any,
) -> dict[str, Any]:
    """Compile one GRAPH source decision with its separate model dependency."""
    import ast

    from verifier.runtime import namespace_consequences
    from verifier.runtime.core_obligation_union import value_digest
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile

    owner = _GRAPH_TOPOLOGY_OWNER
    retained_lineage = {'vstd-current-marker-lineage-certificates': 'sha256:550ab86a0d49ef3f8f5e8c7026fa366d7cecf179bc172011ec4ac22394d6100b', 'vstd-current-marker-lineage-policy-inputs': 'sha256:e27de2b086eb7a651f05118d7633c6af66acd852e71901548857ce63b325551c', 'vstd-current-marker-lineage-request-inputs': 'sha256:24bd15b5c239c796377956279c6f17626a6e629ee9c209512c6530006a2c5bcb'}
    base_ids = set(rows) - retained_lineage.keys()
    if (len(base_ids) != 472 or value_digest(sorted(base_ids)) != 'sha256:d1e92c1811a1b5673566b3f23950009b6882e5276a253dba1ee605a356bb9cd2'
            or (len(rows) != 472 and (
                set(rows) - base_ids != retained_lineage.keys()
                or any(value_digest({field: rows[key].get(field) for field in ('object_id', 'kind', 'specializations', 'payload', 'operands', 'surfaces')}) != digest
                       for key, digest in retained_lineage.items())
            ))):
        raise ValueError("GRAPH_TOPOLOGY_NAMESPACE_SCOPE_DIFFERS")
    identity = ("object_id", "kind", "specializations", "payload", "operands", "surfaces")
    for object_id, path, expected in _GRAPH_TOPOLOGY_OWNER_IDENTITIES:
        row = rows.get(object_id)
        if (row is None or value_digest({key: row.get(key) for key in identity}) != expected
                or [key for key, other in rows.items() if "file:" + path in other.get("surfaces", ())]
                    != [object_id]):
            raise ValueError("GRAPH_TOPOLOGY_SELECTED_OWNER_DIFFERS:" + object_id)
    active = graph_topology_source_selected(rows)
    opening_row = rows[owner]
    answer = opening_row.get("classification", {}).get("GRAPH")
    if not (active or isinstance(answer, dict) and answer.get("status") == UNRESOLVED
            and answer.get("evidence") == []):
        raise ValueError("GRAPH_TOPOLOGY_OPENING_CELL_DIFFERS")
    graph = namespace.get("consequence_graph")
    namespace_consequences.validate_graph(graph, set(rows))
    if (any(owner in (entry["source"], entry["target"]) for entry in graph["edges"])
            or any(owner == entry["object_id"] for entry in graph["effects"])):
        raise ValueError("GRAPH_TOPOLOGY_CONSEQUENCE_SCOPE_DIFFERS")
    for field in ("instance_checks", "execution_checks"):
        table = namespace.get(field)
        if (not isinstance(table, list)
                or any(not isinstance(entry, dict) or type(entry.get("object_id")) is not str
                       or entry["object_id"] == owner for entry in table)):
            raise ValueError("GRAPH_TOPOLOGY_NATIVE_SELECTION_DIFFERS:" + field)

    base = EXPERIMENTS_HARDWARE_PARTIAL_PROFILE
    if (base.canonical_digest != _EXPERIMENT_CATALOG_BASE
            or value_digest(BEHAVIOR_OVERLAY[owner])
                != "sha256:54934e5b3cf3e9429bfb025154da994fc1c107251b650bafcc213a2164f7ab01"
            or effective_review_document()[owner]["GRAPH"] != APPLIES):
        raise ValueError("GRAPH_TOPOLOGY_PROFILE_AUTHORITY_DIFFERS")

    selected_root = Path(root).resolve(strict=True)
    sources = _graph_topology_source_bytes(selected_root, files)
    _require_graph_topology_reason_scope(selected_root, reason_selection)
    analyzer = ast.parse(sources[_GRAPH_TOPOLOGY_SOURCE], filename=_GRAPH_TOPOLOGY_SOURCE)
    model = ast.parse(sources[_GRAPH_TOPOLOGY_MODEL], filename=_GRAPH_TOPOLOGY_MODEL)
    imports = tuple(ast.unparse(node) for node in analyzer.body
                    if isinstance(node, ast.ImportFrom)
                    and node.module in {"verifier.data", "verifier.data.models"})
    if (imports != ("from verifier.data import models as _models",
                    "from verifier.data.models import ProvenanceHypergraph")
            or sum(isinstance(node, ast.ClassDef) and node.name == "ProvenanceHypergraph"
                   for node in model.body) != 1
            or sum(isinstance(node, ast.FunctionDef) and node.name == "analyze_graph_topology"
                   for node in analyzer.body) != 1):
        raise ValueError("GRAPH_TOPOLOGY_DIRECT_IMPORT_DIFFERS")

    original, = (assignment for assignment in base.assignments if assignment.object_id == owner)
    profile = seal_profile(
        "verifier-graph-topology-analyzer-source-review", 1, _GRAPH_TOPOLOGY_BOUNDARY,
        (OriginalKindAssignment(
            owner, original.expected_primary, original.expected_owned_paths,
            original.expected_owned_path_set_digest, original.scope_reason,
            tuple(sorted((*original.decisions, OriginalKindDecision(
                "GRAPH", APPLIES, _GRAPH_TOPOLOGY_BOUNDARY, evidence_paths=(_GRAPH_TOPOLOGY_SOURCE,),
            )), key=lambda decision: decision.kind)),
        ),),
    )
    # The compiler checks the prior VERIFIER decision too. Only GRAPH is contributed.
    compiled = apply_original_kind_profile(
        selected_root, {owner: {**opening_row, "classification": {}, "obligations": {}}},
        dict(files), profile, source_applies={owner: ("GRAPH",)}, selected_object_ids=(owner,),
    )[owner]["classification"]["GRAPH"]
    if compiled["evidence"] != [{"path": _GRAPH_TOPOLOGY_SOURCE,
                                 "sha256": _GRAPH_TOPOLOGY_FILES[_GRAPH_TOPOLOGY_SOURCE]}]:
        raise ValueError("GRAPH_TOPOLOGY_COMPILED_EVIDENCE_DIFFERS")
    if active:
        _require_current_graph_topology_source(rows, compiled)
    if _graph_topology_source_bytes(selected_root, files) != sources:
        raise ValueError("GRAPH_TOPOLOGY_SOURCE_CHANGED_DURING_COMPILATION")
    _require_graph_topology_reason_scope(selected_root, reason_selection)
    return compiled


_UNTRAVERSABILITY_GRAPH_OWNER = 'vstd-untraversability-verifier'
_UNTRAVERSABILITY_GRAPH_REVIEW = {'owned_path': 'src/verifier/interoperability/untraversable.py',
 'owner_identity': 'sha256:cf2f374e9aef9c7bd5b22c611a569bd5ae4b5cec8bf2325d8e0f409aadde110c',
 'base_profile': 'sha256:cdfbc2c7d6e2e9ea8bc2521692629580ea47da0cb65335844755fc30bdccddff',
 'opening_answer': 'sha256:65413975dcd6fcb5ff91a8513b88cbbd122936f3ece7715ca59e75a5698638d1',
 'scoped_profile': 'sha256:39f928c8b0917aebe9a39d7a65ab10dcc263b21cd18e12c3db772bafc65385fa',
 'answer': 'sha256:b9c3bc325ab08f547c05add81a18b47a1c78f6871365179c9827eba8ad294dae',
 'boundary': 'The exact owned observer analyzer recaptures one supplied provenance graph, requires exact '
             'transformation incidence, and computes a bounded backward cone and monotone fact propagation. '
             'The data model, digest helper and evidence session are separately bound. This source review '
             'establishes no evidence effect, conformance, or general confidentiality.',
 'imports': ('verifier.core.evidence', 'verifier.data.models', 'verifier.interoperability.graph_topology'),
 'physical_sources': {'src/verifier/interoperability/untraversable.py': ('vstd-untraversability-verifier',
                                                                         'sha256:a07586e0281267b58e5d7aa70b1302698e1420620304b3d8d7e5154c2258b395'),
                      'src/verifier/core/evidence.py': ('vstd-core-mechanism-executor',
                                                        'sha256:6f014ca0d2fb7c9525e8b5e9785fdee907c59a51cef138fe5a4addadb72111e7'),
                      'src/verifier/interoperability/graph_topology.py': ('vstd-graph-topology-verifier',
                                                                          'sha256:36a6575605feda228a40cf6adaaf2ae75874a1421a2754ee3dd1e4f61cf8d1a0'),
                      'src/verifier/data/models.py': ('vstd-provenance-hypergraph-ledger',
                                                      'sha256:9c0b542a6df0ffac8f707b8542ec8c0c8fc76366b4de64da2fe5d98ebd18b47e')},
 'reason_scope': 'sha256:24f791c44ef8c4d8a468b6c62681c721922f42928be5388fb0c6f5ba8294258c',
 'reason_windows': {'graph-source-route-1fd12ee32c08620a5177': 'sha256:7f3f9e06ba7290aba7136b6326d6b5494f7ac7ad1afe546b8d59a4afd40b8277',
                    'graph-source-route-3ab0c041e23a3602a481': 'sha256:83782d35b0a5834fdeabfd8838364c50f0f97443ff7d1eb9a6009708a30bdfe3',
                    'graph-source-route-8db4675ff1ee518be403': 'sha256:f8e9a6a9ebd75d1def375fccc43a33551606f768f8ab71e1fb871f9f835c18f1',
                    'tier0-graph-vstd-untraversability-verifier-276aaf113e13': 'sha256:f142dabccb7c2723f43fd060affae854332d76b35a27360c1e4bb7fb2d0685e0',
                    'tier1-obligation-ad4d8f19b07b50f49ed4': 'sha256:414cf33ae62d8e240e7f4f5706cdeea81694169462d1c54a5895351c5a1ee88c',
                    'tier2-obligation-b4d88b3b49fd75e16d83': 'sha256:defd6035f867c9713b7254c510652163dba4efe0762213e957b1f882e51346cd',
                    'tier3-obligation-dde368535fb80b03f62a': 'sha256:97085890919fe57801714857a96f7be0c73ff677bdba66694aa2ecfd6637cc0e'}}


def compile_untraversability_graph_source(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    namespace: Mapping[str, Any],
    reason_selection: Any,
) -> dict[str, Any]:
    """Compile the exact selected graph role in the untraversability implementation."""
    return _compile_secondary_graph_source(
        root, rows, files, namespace, reason_selection, _UNTRAVERSABILITY_GRAPH_OWNER,
    )


_EXPERIMENTS_GRAPH_SOURCE_REVIEWS = {'vstd-global-cycle-verifier': {'owned_path': 'src/verifier/interoperability/global_cycle_assessment.py',
                                'owner_identity': 'sha256:02fb0fdc26c98d67f9ac42fe9bf8d78dd5d6df3c2dd6e5370b89272ddf52b59e',
                                'base_profile': 'sha256:cdfbc2c7d6e2e9ea8bc2521692629580ea47da0cb65335844755fc30bdccddff',
                                'opening_answer': 'sha256:65413975dcd6fcb5ff91a8513b88cbbd122936f3ece7715ca59e75a5698638d1',
                                'scoped_profile': 'sha256:7d7fd687b84f3883ce9820113564a8ed4614a64bbf045a878788b1c3b7ed8575',
                                'answer': 'sha256:f15a055a3cac320077cacaa14117515723e84b123dd03822481d75ca7f83d911',
                                'boundary': 'The exact owned cycle evaluator identifies strongly connected '
                                            'dependency groups over a finite declared support graph and '
                                            'binds public selection to independent relation and '
                                            'semantic-grounding receipts. This scoped source review '
                                            'establishes no production grounding, native fulfillment, '
                                            'physical causation or verification effect.',
                                'import_from': ((1, None, (('relation_boundary', None),)),
                                                (1, None, (('source_grounding', None),))),
                                'physical_sources': {'src/verifier/interoperability/global_cycle_assessment.py': ('vstd-global-cycle-verifier',
                                                                                                                  'sha256:e3b31d061defd61b1051fb4284b49142ac164b1686fa9e40ec28ef19f386d5ab'),
                                                     'src/verifier/interoperability/relation_boundary.py': ('vstd-relation-boundary-verifier',
                                                                                                            'sha256:75266489ffe8de4d80dcc5b64e6f84c140791f3c35b89523181741cc6dc1374d'),
                                                     'src/verifier/interoperability/source_grounding.py': ('vstd-source-grounding-verifier',
                                                                                                           'sha256:6a1864abbfbcc7cf8c7143da938f3feb1f7ba1feb810d61e7e1915bbda2e53ad')},
                                'reason_scope': 'sha256:7defaa1d310a53a159b6b2b35383d3aab299d4c930e5ac6df3b6c5b617586d9f',
                                'reason_windows': {'graph-source-route-0a5f97a6d9b8e4a48834': 'sha256:b21c04a6e463156fb1dab83622925fe839397da2609c61e4046be4499c738d46',
                                                   'graph-source-route-97c5d48746f199e97f11': 'sha256:ec4e2da242b8a5b148598e0943aa7eedf904d8c2acf142cfb198ff61ff6644f4',
                                                   'graph-source-route-e4d3eeda1c0b7663eb40': 'sha256:e2fd3530d8154847edc72f8446b9251d2c660322ede1911cc926e38f958a17f9',
                                                   'tier0-graph-vstd-global-cycle-verifier-582869bb7ca8': 'sha256:fab4d8ff93a36e4faf21f582c29de5fb701debbdef47f020e51d030a59f40c70',
                                                   'tier1-required-36a6a60be50392d7dbb5200d6756d363dd25e90bbffa714dd90fb9bdd3d54b1a': 'sha256:355d03ce13dcb9eb0f23e09ba9ebc1bff4b0e9346fc86eb9d5e3fd22db572b23',
                                                   'tier2-required-84edff7fe564e292daab566c358eaff1b83a373f181e85a17f4aef262af62d00': 'sha256:26784f7fea86c0396bcd56f0786f17476966ac6da31b18a7e0581f0e9672b71f',
                                                   'tier3-required-e20646c3a99e06ad35dcc1e1cf1afabb63458f9a139347244e70f4e7f643e9e7': 'sha256:25babc5428ee7fa894061821e952acd41c88326de1e0f81b6d2aaeda78e556fd'}},
 'vstd-authority-composition-verifier': {'owned_path': 'src/verifier/interoperability/authority_composition.py',
                                         'owner_identity': 'sha256:69b3c904a9c55630abae8f6793db109f0e9d59af4fadc5e9f56038710585c80e',
                                         'base_profile': 'sha256:cdfbc2c7d6e2e9ea8bc2521692629580ea47da0cb65335844755fc30bdccddff',
                                         'opening_answer': 'sha256:65413975dcd6fcb5ff91a8513b88cbbd122936f3ece7715ca59e75a5698638d1',
                                         'scoped_profile': 'sha256:2a40d71b83bbdb6dc1dafe5fff0a44fece1f71ad6a2bcfc50a7dfe2f8175f71a',
                                         'answer': 'sha256:24d22d1e091b5ffea971977f38a26c63c098cfbe9c5740f98ad0d72c91992e04',
                                         'boundary': 'The exact owned correspondence evaluator checks a '
                                                     'bounded Cartesian interleaving of independently '
                                                     'declared authority state graphs and refuses a '
                                                     'transition that changes an idle member. Separately '
                                                     'owned typed models and independent commitment '
                                                     'evidence are distinct. This scoped source review '
                                                     'establishes no actual actor authority, native '
                                                     'fulfillment or runtime correspondence.',
                                         'import_from': ((1,
                                                          'network',
                                                          (('AUTHORITY_ACTOR_SCOPES', None),
                                                           ('AUTHORITY_ACTOR_SCOPE_VERSION', None),
                                                           ('AUTHORITY_AXIOM_AGENCY', None),
                                                           ('AUTHORITY_AXIOM_AGENCY_VERSION', None),
                                                           ('AUTHORITY_MODEL_SCHEMA', None),
                                                           ('COMMIT_SCHEMA', None),
                                                           ('AuthorityModel', None),
                                                           ('NetworkError', None),
                                                           ('SiloCommit', None),
                                                           ('_digest', None),
                                                           ('_path', None),
                                                           ('_text', None),
                                                           ('authority_actor_scope_digest', None),
                                                           ('authority_axiom_agency_digest', None),
                                                           ('canonical_bytes', None),
                                                           ('digest_bytes', None))),),
                                         'physical_sources': {'src/verifier/interoperability/authority_composition.py': ('vstd-authority-composition-verifier',
                                                                                                                         'sha256:e58990905e54c2adacc0e114bfe90db99a3a0d399dfd47bd4dbfc6c7ea481593'),
                                                              'src/verifier/interoperability/network.py': ('vstd-artifact-network-history',
                                                                                                           'sha256:5f4fbe78301544fedeaa12495fdda34020965d7f2f351e07a9a356ad32c42950')},
                                         'reason_scope': 'sha256:22337e669979dd60e7181ec42d91c8145838be13922bec9063b84180c82270f3',
                                         'reason_windows': {'graph-source-route-7c2aaa356f53d5d5575e': 'sha256:b44068c5b66327b9802cd6026ba86931e511979c8fe58702002e058ba45c6b57',
                                                            'graph-source-route-d181af113407448bdd30': 'sha256:9f083fd068f42ed3f7ce29f7084df6c2e953f55bfeccbe607e13c9e065d4d9dd',
                                                            'graph-source-route-dda3ee25b6f708508dd3': 'sha256:cef5ce2e2cb413b6222b205b940f56076519d07f7912d647dfe23f0b3653d7ae',
                                                            'tier0-graph-vstd-authority-composition-verifier-a9db077a2865': 'sha256:db5dcb7f32434f36f2358bacb6d9f6ca1903188f58268e36dab78009a2c565bc',
                                                            'tier1-required-f9cc59bcbbd1cb9c35dd732f5bce0b0443f1a7d27e62b03ab52c8e5d5d78cfe2': 'sha256:619e22d4bb5b07ade37cec9bdd492c0f5ce967d074c28560215b357ca41aaa11',
                                                            'tier2-required-aa5acae6d5593f161a99cf138e4831ea8b2a02e1d3b4402f09378d1a99820e61': 'sha256:3f423d4d51442b7e12f46a790cc6e8be0d33f67cb1bed4476dd2d9373450763e',
                                                            'tier3-required-40dfe70bffc4a405348652cfbc6ab759de0a1fb546e196dd45c84cbe3720bfc2': 'sha256:5c1633f64f7576c60a045b92b89cdc3bdb72b6a1d6c0ca7d6215d60c0dd5f766'}}}


def compile_global_cycle_graph_source(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    namespace: Mapping[str, Any],
    reason_selection: Any,
) -> dict[str, Any]:
    """Compile the exact selected GRAPH role for the global cycle verifier."""
    return _compile_secondary_graph_source(
        root, rows, files, namespace, reason_selection, "vstd-global-cycle-verifier",
    )


def compile_authority_composition_graph_source(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    namespace: Mapping[str, Any],
    reason_selection: Any,
) -> dict[str, Any]:
    """Compile the exact selected GRAPH role for the authority-composition verifier."""
    return _compile_secondary_graph_source(
        root, rows, files, namespace, reason_selection, "vstd-authority-composition-verifier",
    )


_GEOMETRY_GRAPH_OWNER = 'vstd-geometry-consistency-verifier'
_GEOMETRY_GRAPH_REVIEW = {'owned_paths': ('src/verifier/interoperability/geometry_conflicts.py',
                 'src/verifier/interoperability/geometry_constraints.py'),
 'owner_identity': 'sha256:9eb58f9263ec64a9f7baf50acf303c3b14dee5791b68dd321b47e297e034b3fb',
 'base_profile': 'sha256:cdfbc2c7d6e2e9ea8bc2521692629580ea47da0cb65335844755fc30bdccddff',
 'opening_answer': 'sha256:65413975dcd6fcb5ff91a8513b88cbbd122936f3ece7715ca59e75a5698638d1',
 'scoped_profile': 'sha256:abf0308e2b15bb098584003a2c55bfdf06ca7efa81dcacd3fb9e90a756985b73',
 'answer': 'sha256:1fb263f4760ca4b7178cedc3f23a9f9eaf6ddc67412b84f5948f6ac530f03e87',
 'boundary': 'The two exact owned geometry review sources recapture explicit coordinate identities. The '
             'conflict analyzer checks a supplied finite directed proposition dependency graph and reports '
             'cycle witnesses. The separate named Boolean constraint source rebinds canonical geometries and '
             'checks satisfiability or a refutation under independent bounds. This source review establishes '
             'no physical geometry, causal validity, device effect, native fulfillment, or authority.',
 'physical_sources': {'src/verifier/core/certificate.py': ('vstd-core-pure-verifier',
                                                           'sha256:c657e7777a850e584b7c010f8f7ff778b5269507db3eb0b2ac362a7cdac4cd67'),
                      'src/verifier/core/geometry.py': ('vstd-core-pure-verifier',
                                                        'sha256:3a5bdc22affff2437fbf12e9439a9552cfa183ac9ae3809e04a73333297a444d'),
                      'src/verifier/core/geometry_io.py': ('vstd-core-pure-verifier',
                                                           'sha256:d5c4493dea8d5ff6c96a5b1c2bd4e46bb4428f9079e41b47dbf61687a66a4cec'),
                      'src/verifier/core/receipt.py': ('vstd-core-receipt-transaction',
                                                       'sha256:f45335e0415fbc305d9bf36950edd2cc42c119477e4fc8c77eadd591e5309d27'),
                      'src/verifier/core/refutation.py': ('vstd-core-pure-verifier',
                                                          'sha256:778836a295519010a330cd731f53824f18b76685ad7caadde3ad8ecb7d350f6e'),
                      'src/verifier/interoperability/geometry_conflicts.py': ('vstd-geometry-consistency-verifier',
                                                                              'sha256:12f85c9cd3fe4cf98ffb1d9344db01ab844f362c6240745a3c75b8cbd06abb03'),
                      'src/verifier/interoperability/geometry_constraints.py': ('vstd-geometry-consistency-verifier',
                                                                                'sha256:c581895a615a4471ca5d43034058d20a2b8ee333e14c5d41168d298a3d238c46')},
 'supplier_identities': {'vstd-core-pure-verifier': 'sha256:9a89ce37d3277bd9df6e11b4a47e6aa4c8e5da510cc1a9bb9bfcf3ed4583f9b6',
                         'vstd-core-receipt-transaction': 'sha256:ec67ff377773e5df17bfbe3a8f9ffd8099e796de76f306738dbbe6a9629a9cb4'},
 'imports_by_source': {'src/verifier/core/geometry_io.py': (('verifier.core.geometry', 'Coordinate', None),
                                                            ('verifier.core.geometry',
                                                             'CoordinateJudgment',
                                                             None),
                                                            ('verifier.core.geometry',
                                                             'CoordinateStatus',
                                                             None),
                                                            ('verifier.core.geometry', 'Facet', None),
                                                            ('verifier.core.geometry',
                                                             'GEOMETRY_SCHEMA_VERSION',
                                                             None),
                                                            ('verifier.core.geometry', 'Grain', None),
                                                            ('verifier.core.geometry', 'Horizon', None),
                                                            ('verifier.core.geometry', 'HorizonKind', None),
                                                            ('verifier.core.geometry', 'Locus', None),
                                                            ('verifier.core.geometry', 'LocusKind', None),
                                                            ('verifier.core.geometry', 'Novelty', None),
                                                            ('verifier.core.geometry', 'NoveltyKind', None),
                                                            ('verifier.core.geometry',
                                                             'ReconstructionAttempt',
                                                             None),
                                                            ('verifier.core.geometry', 'Residual', None),
                                                            ('verifier.core.geometry',
                                                             'ResidualDisposition',
                                                             None),
                                                            ('verifier.core.geometry', 'ResidualType', None),
                                                            ('verifier.core.geometry', 'Seam', None),
                                                            ('verifier.core.geometry', 'Stratum', None),
                                                            ('verifier.core.geometry', 'Subject', None),
                                                            ('verifier.core.geometry', 'ValenceStatus', None),
                                                            ('verifier.core.geometry',
                                                             'VerificationGeometry',
                                                             None),
                                                            ('verifier.core.geometry',
                                                             'VerificationLayer',
                                                             None),
                                                            ('verifier.core.geometry',
                                                             'VerificationMechanism',
                                                             None),
                                                            ('verifier.core.geometry',
                                                             'VerificationSurface',
                                                             None),
                                                            ('verifier.core.geometry',
                                                             'VerificationValence',
                                                             None),
                                                            ('verifier.core.receipt',
                                                             'StrictJsonError',
                                                             None),
                                                            ('verifier.core.receipt',
                                                             'strict_json_loads',
                                                             None)),
                       'src/verifier/core/refutation.py': (('verifier.core.certificate',
                                                            'certificate',
                                                            'gdc'),),
                       'src/verifier/interoperability/geometry_conflicts.py': (('verifier.core.geometry',
                                                                                'CoordinateStatus',
                                                                                None),
                                                                               ('verifier.core.geometry',
                                                                                'VerificationGeometry',
                                                                                None)),
                       'src/verifier/interoperability/geometry_constraints.py': (('verifier.core.geometry_io',
                                                                                  'load_verification_geometry',
                                                                                  None),
                                                                                 ('verifier.core.receipt',
                                                                                  'strict_json_loads',
                                                                                  None),
                                                                                 ('verifier.core.refutation',
                                                                                  'ProofProducingDPLL',
                                                                                  None),
                                                                                 ('verifier.core.refutation',
                                                                                  'RefutationCertificate',
                                                                                  None),
                                                                                 ('verifier.core.refutation',
                                                                                  'RefutationChecker',
                                                                                  None),
                                                                                 ('verifier.interoperability.geometry_conflicts',
                                                                                  'SharedPropositionIdentity',
                                                                                  None))},
 'reason_scope': 'sha256:bdd39f57a2d3e4b92c39a04b3cfae638340396238b3c1f961a6f3ad0c7b5e84c',
 'reason_windows': {'graph-source-route-78ae78850ee9296f23ee': 'sha256:4d2130f0c52840c533e20e898ed702afaa51167a0f214a1d15f99ddb941a64df',
                    'graph-source-route-8bb3f93d877b26e23677': 'sha256:73954ef26665dd60eedce91030ef9349e81a8c7223e620cc1aff5fca3e4c8e9e',
                    'graph-source-route-f5ed42ba5525333635cf': 'sha256:b99d82cf83e2f042caf1e4ce1329c9b310f80bb65163f96a32139e5983f5e64f',
                    'tier0-graph-vstd-geometry-consistency-verifier-03f9c2228f6d': 'sha256:abfc51fd1c60eb3dd9c2668c09bf78e2063e0ba90f674e25107a8cbd94d23fd7',
                    'tier1-required-02c18e2ac15f559be1198b1c8e9125d0f6d69b886cfced4ef4687a9c23daa0c5': 'sha256:58ccdca7f0a8120c3abf634f6025d68adb23323b654b247e3baa6db2ee566b35',
                    'tier2-required-8db5f8ae0e72052b820c59385cf70bb99c7e69f02ee7ed4fcbd6c66e38706ec5': 'sha256:f8ffb032a8f8bfb32457259b01f22b48250289a55fe6c37e51016b02c09612ac',
                    'tier3-required-09c05a128825aff67db6c9ea87588c30a15dcfbdd43e67d5f2e6b434b4105abe': 'sha256:5f58b4c617b5e66cc39715611e942410f05415bf9ba923a0649d6fabde2d06b8'}}


def compile_geometry_consistency_graph_source(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    namespace: Mapping[str, Any],
    reason_selection: Any,
) -> dict[str, Any]:
    """Compile the GRAPH role over both exact owned geometry sources."""
    return _compile_secondary_graph_source(
        root, rows, files, namespace, reason_selection, _GEOMETRY_GRAPH_OWNER,
    )


def _compile_secondary_graph_source(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    namespace: Mapping[str, Any],
    reason_selection: Any,
    owner: str,
) -> dict[str, Any]:
    """Compile a registered fixed source review through its original partition."""
    import ast

    from verifier.runtime import namespace_consequences
    from verifier.runtime.core_obligation_union import value_digest
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile
    from verifier.runtime.package_source_profile_carry import _read_review_source

    geometry_scope = owner == _GEOMETRY_GRAPH_OWNER
    if geometry_scope:
        review = _GEOMETRY_GRAPH_REVIEW
        base = EXPERIMENTS_HARDWARE_PARTIAL_PROFILE
    elif owner in _EXPERIMENTS_GRAPH_SOURCE_REVIEWS:
        review = _EXPERIMENTS_GRAPH_SOURCE_REVIEWS[owner]
        base = EXPERIMENTS_HARDWARE_PARTIAL_PROFILE
    elif owner == _UNTRAVERSABILITY_GRAPH_OWNER:
        review = _UNTRAVERSABILITY_GRAPH_REVIEW
        base = EXPERIMENTS_HARDWARE_PARTIAL_PROFILE
    else:
        from verifier.runtime import package_original_kind_catalog_domains as domains

        if owner != domains._CERTIFICATE_DEPENDENCY_GRAPH_OWNER:
            raise ValueError("GRAPH_SOURCE_COHORT_OWNER_UNREGISTERED")
        review = domains._CERTIFICATE_DEPENDENCY_GRAPH_REVIEW
        base = domains.DOMAIN_ORIGINAL_KIND_PROFILE

    retained_lineage = {'vstd-current-marker-lineage-certificates': 'sha256:550ab86a0d49ef3f8f5e8c7026fa366d7cecf179bc172011ec4ac22394d6100b', 'vstd-current-marker-lineage-policy-inputs': 'sha256:e27de2b086eb7a651f05118d7633c6af66acd852e71901548857ce63b325551c', 'vstd-current-marker-lineage-request-inputs': 'sha256:24bd15b5c239c796377956279c6f17626a6e629ee9c209512c6530006a2c5bcb'}
    base_ids = set(rows) - retained_lineage.keys()
    if (len(base_ids) != 472 or value_digest(sorted(base_ids)) != 'sha256:d1e92c1811a1b5673566b3f23950009b6882e5276a253dba1ee605a356bb9cd2'
            or (len(rows) != 472 and (
                set(rows) - base_ids != retained_lineage.keys()
                or any(value_digest({field: rows[key].get(field) for field in ('object_id', 'kind', 'specializations', 'payload', 'operands', 'surfaces')}) != digest
                       for key, digest in retained_lineage.items())
            ))):
        raise ValueError("GRAPH_SOURCE_COHORT_NAMESPACE_DIFFERS")
    namespace_rows = namespace.get("objects")
    if type(namespace_rows) is not list:
        raise ValueError("GRAPH_SOURCE_COHORT_NAMESPACE_DIFFERS")
    bound = {row["object_id"]: row for row in namespace_rows}
    if len(bound) != len(namespace_rows) or bound.keys() != rows.keys():
        raise ValueError("GRAPH_SOURCE_COHORT_NAMESPACE_DIFFERS")
    identity = ("object_id", "kind", "specializations", "payload", "operands", "surfaces")
    opening_row = rows[owner]
    if any(value_digest({key: row.get(key) for key in identity}) != review["owner_identity"]
           for row in (opening_row, bound[owner])):
        raise ValueError("GRAPH_SOURCE_COHORT_OWNER_DIFFERS:" + owner)
    if geometry_scope and any(
        value_digest({key: context.get(supplier, {}).get(key) for key in identity}) != expected
        for context in (rows, bound)
        for supplier, expected in review["supplier_identities"].items()
    ):
        raise ValueError("GRAPH_SOURCE_COHORT_GEOMETRY_SUPPLIER_IDENTITY_DIFFERS")
    if base.canonical_digest != review["base_profile"]:
        raise ValueError("GRAPH_SOURCE_COHORT_PROFILE_DIFFERS:" + owner)
    prior = opening_row.get("classification", {}).get("GRAPH")
    if type(prior) is not dict or (prior.get("status") != APPLIES
            and value_digest(prior) != review["opening_answer"]):
        raise ValueError("GRAPH_SOURCE_COHORT_OPENING_CELL_DIFFERS:" + owner)

    graph = namespace.get("consequence_graph")
    namespace_consequences.validate_graph(graph, set(rows))
    if (any(owner in (entry["source"], entry["target"]) for entry in graph["edges"])
            or any(owner == entry["object_id"] for entry in graph["effects"])):
        raise ValueError("GRAPH_SOURCE_COHORT_CONSEQUENCE_DIFFERS:" + owner)
    for field in ("instance_checks", "execution_checks"):
        table = namespace.get(field)
        if (type(table) is not list or any(type(entry) is not dict
                or type(entry.get("object_id")) is not str or entry["object_id"] == owner for entry in table)):
            raise ValueError("GRAPH_SOURCE_COHORT_NATIVE_SELECTION_DIFFERS:" + field)

    selected_root = Path(root).resolve(strict=True)
    captured = {}
    for path, (supplier, expected) in review["physical_sources"].items():
        for context in (rows, bound):
            if ([identifier for identifier, row in context.items() if "file:" + path in row.get("surfaces", ())]
                    != [supplier] or context[supplier].get("object_id") != supplier):
                raise ValueError("GRAPH_SOURCE_COHORT_SOURCE_OWNER_DIFFERS:" + path)
        if files.get(path) != expected:
            raise ValueError("GRAPH_SOURCE_COHORT_CENSUS_DIFFERS:" + path)
        raw = _read_review_source(selected_root, path)
        if "sha256:" + sha256(raw).hexdigest() != expected:
            raise ValueError("GRAPH_SOURCE_COHORT_PHYSICAL_SOURCE_DIFFERS:" + path)
        captured[path] = raw
    if geometry_scope:
        owned_paths = review["owned_paths"]
        for path, import_shape in review["imports_by_source"].items():
            package = path.removeprefix("src/").removesuffix(".py").replace("/", ".").rpartition(".")[0]
            imports = []
            for node in ast.walk(ast.parse(captured[path], filename=path)):
                if not isinstance(node, ast.ImportFrom):
                    continue
                if node.level == 1:
                    module = package + "." + node.module if node.module else package
                elif not node.level and (node.module or "").startswith("verifier."):
                    module = node.module
                elif node.level:
                    raise ValueError("GRAPH_SOURCE_COHORT_SOURCE_IMPORTS_DIFFER:" + owner)
                else:
                    continue
                imports.extend((module if node.module else module + "." + item.name, item.name, item.asname)
                               for item in node.names)
            if set(imports) != set(import_shape) or len(imports) != len(import_shape):
                raise ValueError("GRAPH_SOURCE_COHORT_SOURCE_IMPORTS_DIFFER:" + owner)
        imports_match = True
    else:
        owner_path = review["owned_path"]
        tree = ast.parse(captured[owner_path], filename=owner_path)
        if owner in _EXPERIMENTS_GRAPH_SOURCE_REVIEWS:
            actual_imports = {
                (node.level, node.module, tuple((item.name, item.asname) for item in node.names))
                for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                and (node.level or (node.module or "").startswith("verifier."))
            }
            imports_match = actual_imports == set(review["import_from"])
        else:
            imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                       and node.module and node.module.startswith("verifier.")}
            imports_match = imports == set(review["imports"])
        owned_paths = (owner_path,)
    if not imports_match:
        raise ValueError("GRAPH_SOURCE_COHORT_SOURCE_IMPORTS_DIFFER:" + owner)

    _require_secondary_graph_reason_scope(selected_root, owner, review, reason_selection)
    assignment, = (item for item in base.assignments if item.object_id == owner)
    if assignment.expected_owned_paths != owned_paths or any(item.kind == "GRAPH" for item in assignment.decisions):
        raise ValueError("GRAPH_SOURCE_COHORT_PARTITION_DIFFERS:" + owner)
    rationale = review["boundary"]
    scoped = seal_profile(
        "verifier-" + owner.removeprefix("vstd-") + "-graph-source-review", 1, rationale,
        (OriginalKindAssignment(
            owner, assignment.expected_primary, assignment.expected_owned_paths,
            assignment.expected_owned_path_set_digest, assignment.scope_reason,
            tuple(sorted((*assignment.decisions,
                          OriginalKindDecision("GRAPH", APPLIES, rationale, evidence_paths=owned_paths)),
                         key=lambda item: item.kind)),
        ),),
    )
    if scoped.canonical_digest != review["scoped_profile"]:
        raise ValueError("GRAPH_SOURCE_COHORT_PROFILE_DIFFERS:" + owner)
    compiled = apply_original_kind_profile(
        selected_root, {owner: {**opening_row, "classification": {}, "obligations": {}}},
        dict(files), scoped, source_applies={owner: ("GRAPH",)}, selected_object_ids=(owner,),
    )[owner]["classification"]["GRAPH"]
    compact = {**compiled, "reason": namespace_consequences.compiled_classification_reason(
        APPLIES, compiled["reason"],
    )}
    if value_digest(compact) != review["answer"] or (prior["status"] == APPLIES and prior not in (compiled, compact)):
        raise ValueError("GRAPH_SOURCE_COHORT_COMPILED_ANSWER_DIFFERS:" + owner)
    for path, data in captured.items():
        if _read_review_source(selected_root, path) != data:
            raise ValueError("GRAPH_SOURCE_COHORT_CLOSING_SOURCE_DIFFERS:" + path)
    _require_secondary_graph_reason_scope(selected_root, owner, review, reason_selection)
    return compiled


def _require_secondary_graph_reason_scope(
    root: Path,
    owner: str,
    review: Mapping[str, Any],
    reason_selection: Any,
) -> None:
    from verifier.runtime.core_obligation_union import value_digest
    from verifier.runtime.package_source_profile_carry import _read_review_regular
    from verifier.runtime.tier_zero_reasoning.integration import RootReasonSelection

    if type(reason_selection) is not RootReasonSelection:
        raise ValueError("GRAPH_SOURCE_COHORT_SOLE_REASON_SELECTION_REQUIRED")
    authority = reason_selection.authority
    ledger = root / "reasons.vstd"
    if (authority.get("path") != "reasons.vstd"
            or authority.get("objects_registry_path") != "objects.vstd"
            or authority.get("authored_input_count") != 1
            or authority.get("only_authored_reason_input") is not True
            or ledger.resolve(strict=True) != ledger):
        raise ValueError("GRAPH_SOURCE_COHORT_SOLE_LEDGER_DIFFERS")
    raw = _read_review_regular(ledger, root=root, limit=64 * 1024 * 1024,
                              target=root / "objects.vstd")
    if authority.get("sha256") != "sha256:" + sha256(raw).hexdigest():
        raise ValueError("GRAPH_SOURCE_COHORT_SOLE_LEDGER_DIFFERS")
    claims = [item for item in reason_selection.classification_decisions
              if (item["object_id"], item["object_kind"]) == (owner, "GRAPH")]
    demands = sorted((item for item in reason_selection.obligation_decisions
                      if item["object_id"] == owner and item["coordinate"].startswith("GRAPH-")
                      and not item["coordinate"].startswith("GRAPH-4.")),
                     key=lambda item: item["coordinate"])
    if (len(claims) != 1 or len(demands) != 6
            or value_digest({"claims": claims, "demands": demands}) != review["reason_scope"]):
        raise ValueError("GRAPH_SOURCE_COHORT_AUTHORED_REASON_SCOPE_DIFFERS:" + owner)
    for identifier, expected in review["reason_windows"].items():
        header = b"\nreason " + identifier.encode("ascii") + b"\n"
        if raw.count(header) != 1:
            raise ValueError("GRAPH_SOURCE_COHORT_REASON_WINDOW_DIFFERS:" + identifier)
        _, _, tail = raw.partition(header)
        body, _, _ = tail.partition(b"\n\n")
        window = header[1:] + body.rstrip(b"\n") + b"\n"
        if "sha256:" + sha256(window).hexdigest() != expected:
            raise ValueError("GRAPH_SOURCE_COHORT_REASON_WINDOW_DIFFERS:" + identifier)



_RECEIPT_SOURCE_REVIEWS = {'vstd-proposition-transfer-verifier': {'base_profile': 'sha256:cdfbc2c7d6e2e9ea8bc2521692629580ea47da0cb65335844755fc30bdccddff',
                                        'behavior_overlay': 'sha256:d0fa92545a61f556b5cfc963d46fde59f25d694daffbd3a35de7f74d34a9261e',
                                        'boundary': 'The finite proposition-transfer checker produces an unsigned '
                                                    'canonical receipt over the exact declaration, registered rule '
                                                    'profile and bounded assessment. The rechecker recomputes from '
                                                    'independently supplied bytes and rejects both crossed bindings and '
                                                    'a digest-corrected receipt that does not reproduce. This source '
                                                    'role grants no issuer identity, trusted deposition, external '
                                                    'custody, or native receipt fulfillment.',
                                        'compiled_answer': 'sha256:5da589d67720d15a79959f1ccad2b77595c2cbb5cac62e249ffb18419c2970ed',
                                        'opening_answer': 'sha256:65413975dcd6fcb5ff91a8513b88cbbd122936f3ece7715ca59e75a5698638d1',
                                        'owned_path': 'src/verifier/interoperability/proposition_transfer.py',
                                        'reason_scope': 'sha256:b53e660038d8e7347abfaa729ca4928fd6378ff28c89cdde1ab4d7abe426f7ed',
                                        'reason_windows': {'receipt-source-route-21ed0ed21e36af1b3dcf': 'sha256:fef1375ca3b4e21d2b340af0243b337200cfccdd33e4f8ae89fb4e3b5d28cc45',
                                                           'receipt-source-route-a8e782e0503ca38f9cc5': 'sha256:842a4da23059a8681ac654d8e151ea7ac8b281bc37b198102bc246bd5edf2178',
                                                           'receipt-source-route-b96eb3a06be21cbfe066': 'sha256:3ef6328d289fcf8beb72559e639a491202e7fb03ca18be8aae0d007f10ef74ee',
                                                           'tier0-receipt-vstd-proposition-transfer-verifier-15a590d6ccf5': 'sha256:99da5513596d18a7fed241998066a9eeafe872ac5a286e694fbd5fbd6a4c4992',
                                                           'tier1-obligation-cabfd999198a37840180': 'sha256:b2a1c257cda105f889f08f52f2cb9c269364aedfe4f8b65bf0a9c3cac3e51ac4',
                                                           'tier2-obligation-a3837895ac1ee45fea5d': 'sha256:62c0702f882480714e91f9897ebe4ecc15a161b86304f95b4e873e2ac1ec292d',
                                                           'tier3-obligation-64ab3722f0a96e2d718e': 'sha256:e86aa80293e53a79811e51a08d1b5051a20bcd4aabeda59715a3ec2dbc764b39'},
                                        'scoped_profile': 'sha256:1d6b72ceb6fee706e618c8d2754a78679cfb22f19c60c42a3dc6e0c0265e69cd',
                                        'sources': {'src/verifier/interoperability/network.py': ('vstd-artifact-network-history',
                                                                                                 'sha256:08edeaef0dcea6ad61256220fe006b6952ce10a6ed7f0a7be8d3edd1d140aacf',
                                                                                                 'sha256:5f4fbe78301544fedeaa12495fdda34020965d7f2f351e07a9a356ad32c42950'),
                                                    'src/verifier/interoperability/proposition_transfer.py': ('vstd-proposition-transfer-verifier',
                                                                                                              'sha256:74d9101d46781d76c41b668b2cff2aba4daaf8eb7ebeca40ee0266438bf87240',
                                                                                                              'sha256:97ca69992ec6f6de21697211758893d304db431556d366a6c9abd6606d2cc4ab'),
                                                    'src/verifier/profiles/proposition-transfer-rule-1.json': ('vstd-proposition-transfer-assets',
                                                                                                               'sha256:3ab9ac98ae77a84f5da93bb8b74b508d35a36ab96d44de57476f4f870ad1b0e8',
                                                                                                               'sha256:b4cf102904ff248c048d947b093ae3d89deb4ca16582a8f3744ac7f7f3d1a58c')}},
 'vstd-relation-boundary-verifier': {'base_profile': 'sha256:cdfbc2c7d6e2e9ea8bc2521692629580ea47da0cb65335844755fc30bdccddff',
                                     'behavior_overlay': 'sha256:492d8a9244a744b81d4d1ecb6bb06c1b3ddb5bdd5f340a37fdb697f8c1b3b402',
                                     'boundary': 'The finite relation-boundary checker produces a canonical receipt over '
                                                 'the declaration, source and target, evidence, and mechanism '
                                                 'coordinates. The rechecker recomputes the bounded mapping with '
                                                 'independently supplied bytes and refuses crossed or missing evidence. '
                                                 'This source role grants no general translation, issuer identity, '
                                                 'external custody, or native receipt fulfillment.',
                                     'compiled_answer': 'sha256:df8259304b383ab100e26f57853fb6bf3e01d8e6f74bdf99d5cfe4c052e0c705',
                                     'opening_answer': 'sha256:65413975dcd6fcb5ff91a8513b88cbbd122936f3ece7715ca59e75a5698638d1',
                                     'owned_path': 'src/verifier/interoperability/relation_boundary.py',
                                     'reason_scope': 'sha256:8f492d00146d066b1735c438c48027e0363e8f68c866cc124228a6ed81aaa87b',
                                     'reason_windows': {'receipt-source-route-449c673727871f70e84c': 'sha256:70e8a774d06a157ddfb2564be07ff1ceeeb5db6855a8cd746e4658e6a6aa9264',
                                                        'receipt-source-route-ca2bf1589ed40a8c47cc': 'sha256:81144bc86e6bbdd956cde40d774f8d4527268f6793c8d6970ea78c7047cdb079',
                                                        'receipt-source-route-e12e8e750054cb75dae8': 'sha256:bfacdba76d9c48aee11c3235bd7215997619fcd6a3cc2e905e2ea46522a88715',
                                                        'tier0-receipt-vstd-relation-boundary-verifier-dca4a05787e6': 'sha256:99cbdc8afd1aa806dddb7dbc27919ae54187a9e0417758cbab0f6a3413fd4baa',
                                                        'tier1-obligation-0cea6377d51acb3589c9': 'sha256:b14fb2f2b117b5593acb925c760b9238143a1e41afb219fd5622932c28865d73',
                                                        'tier2-obligation-f86b18c54d04e0891bea': 'sha256:7be76800f5c4286c62025bad02023121bc3b453e536c71f861b4529284b3f743',
                                                        'tier3-obligation-1d9732c6e9349cc3048d': 'sha256:c5f0490be5c4d31e0eae7188669cb8b2b8b1c0244a1cd21ebd953ad610460893'},
                                     'scoped_profile': 'sha256:e236b55db0155b8cab34769555d1e753c35994fe45a53dfbe58367bbe1c37f21',
                                     'sources': {'src/verifier/interoperability/network.py': ('vstd-artifact-network-history',
                                                                                              'sha256:08edeaef0dcea6ad61256220fe006b6952ce10a6ed7f0a7be8d3edd1d140aacf',
                                                                                              'sha256:5f4fbe78301544fedeaa12495fdda34020965d7f2f351e07a9a356ad32c42950'),
                                                 'src/verifier/interoperability/relation_boundary.py': ('vstd-relation-boundary-verifier',
                                                                                                        'sha256:2d2fc96681704d557b835cf3d573164e6c7fdccac170be6d1750ea23c4cf446a',
                                                                                                        'sha256:75266489ffe8de4d80dcc5b64e6f84c140791f3c35b89523181741cc6dc1374d'),
                                                 'src/verifier/interoperability/source_grounding.py': ('vstd-source-grounding-verifier',
                                                                                                       'sha256:3a0cdfd4291e80446271301d2c05bd5e30b7dfcc4edbaa0b30738a1d8ad3436d',
                                                                                                       'sha256:6a1864abbfbcc7cf8c7143da938f3feb1f7ba1feb810d61e7e1915bbda2e53ad'),
                                                 'src/verifier/profiles/relation-boundary-mechanism-1.json': ('vstd-relation-boundary-assets',
                                                                                                              'sha256:2ca4f2c182eea7afba3be132e00716ce221f7bb77ee9e5af7f64593ea13554f1',
                                                                                                              'sha256:1c127027d5c007216904918586fa1a447c8e8996bb2b6326f523df31a61f9e5b')}}}


def selected_receipt_source_owners(rows: Mapping[str, Mapping[str, Any]]) -> tuple[str, ...]:
    """Identify every attempted positive receipt enrollment for the registered owners."""
    return tuple(
        owner for owner in _RECEIPT_SOURCE_REVIEWS
        if isinstance(answer := rows.get(owner, {}).get("classification", {}).get("RECEIPT"), dict)
        and answer.get("status") == APPLIES
    )


def _require_receipt_source_reasons(
    root: Path, owners: tuple[str, ...], reason_selection: Any,
) -> None:
    from verifier.runtime.core_obligation_union import value_digest
    from verifier.runtime.package_source_profile_carry import _read_review_regular
    from verifier.runtime.tier_zero_reasoning.integration import RootReasonSelection

    if type(reason_selection) is not RootReasonSelection:
        raise ValueError("RECEIPT_SOURCE_SOLE_REASON_SELECTION_REQUIRED")
    authority = reason_selection.authority
    ledger = root / "reasons.vstd"
    if (authority.get("path") != "reasons.vstd"
            or authority.get("objects_registry_path") != "objects.vstd"
            or authority.get("authored_input_count") != 1
            or authority.get("only_authored_reason_input") is not True
            or ledger.resolve(strict=True) != ledger):
        raise ValueError("RECEIPT_SOURCE_SOLE_LEDGER_DIFFERS")
    raw = _read_review_regular(ledger, root=root, limit=64 * 1024 * 1024,
                              target=root / "objects.vstd")
    if authority.get("sha256") != "sha256:" + sha256(raw).hexdigest():
        raise ValueError("RECEIPT_SOURCE_SOLE_LEDGER_DIFFERS")
    for owner in owners:
        review = _RECEIPT_SOURCE_REVIEWS[owner]
        claims = [item for item in reason_selection.classification_decisions
                  if (item["object_id"], item["object_kind"]) == (owner, "RECEIPT")]
        demands = sorted((item for item in reason_selection.obligation_decisions
                          if item["object_id"] == owner and item["coordinate"].startswith("RECEIPT-")
                          and not item["coordinate"].startswith("RECEIPT-4.")),
                         key=lambda item: item["coordinate"])
        if value_digest({"claims": claims, "demands": demands}) != review["reason_scope"]:
            raise ValueError("RECEIPT_SOURCE_AUTHORED_SCOPE_DIFFERS:" + owner)
        for identifier, seal in review["reason_windows"].items():
            header = b"\nreason " + identifier.encode("ascii") + b"\n"
            if raw.count(header) != 1:
                raise ValueError("RECEIPT_SOURCE_REASON_WINDOW_DIFFERS:" + identifier)
            _, _, tail = raw.partition(header)
            body, _, _ = tail.partition(b"\n\n")
            window = header[1:] + body.rstrip(b"\n") + b"\n\n"
            if "sha256:" + sha256(window).hexdigest() != seal:
                raise ValueError("RECEIPT_SOURCE_REASON_WINDOW_DIFFERS:" + identifier)


def compile_owned_receipt_sources(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    namespace: Mapping[str, Any],
    reason_selection: Any,
    *,
    requested_owners: tuple[str, ...] = (),
) -> dict[str, dict[str, Any]]:
    """Compile only the two reviewed local receipt roles through their original partition."""
    from verifier.runtime import namespace_consequences
    from verifier.runtime.core_obligation_union import value_digest
    from verifier.runtime.package_original_kind_review import apply_original_kind_profile
    from verifier.runtime.package_source_profile_carry import _read_review_source

    selected = selected_receipt_source_owners(rows)
    if (type(requested_owners) is not tuple
            or any(type(owner) is not str or owner not in _RECEIPT_SOURCE_REVIEWS
                   for owner in requested_owners)
            or len(set(requested_owners)) != len(requested_owners)):
        raise ValueError("RECEIPT_SOURCE_OWNER_UNREGISTERED")
    owners = tuple(sorted(set(selected) | set(requested_owners)))
    if not owners:
        return {}
    physical = Path(root).resolve(strict=True)
    namespace_rows = namespace.get("objects")
    # The installed baseline remains exactly the reviewed owner ID set.
    # This successor permits only its three exact static lineage artifact owners.
    retained_extensions = {'vstd-current-marker-lineage-certificates': 'sha256:550ab86a0d49ef3f8f5e8c7026fa366d7cecf179bc172011ec4ac22394d6100b', 'vstd-current-marker-lineage-policy-inputs': 'sha256:e27de2b086eb7a651f05118d7633c6af66acd852e71901548857ce63b325551c', 'vstd-current-marker-lineage-request-inputs': 'sha256:24bd15b5c239c796377956279c6f17626a6e629ee9c209512c6530006a2c5bcb'}
    base_ids = set(rows) - retained_extensions.keys()
    if (len(base_ids) != 472 or value_digest(sorted(base_ids)) != 'sha256:d1e92c1811a1b5673566b3f23950009b6882e5276a253dba1ee605a356bb9cd2'
            or (len(rows) != 472 and (
                set(rows) - base_ids != retained_extensions.keys()
                or any(value_digest({field: rows[key].get(field) for field in ('object_id', 'kind', 'specializations', 'payload', 'operands', 'surfaces')}) != digest
                       for key, digest in retained_extensions.items())
            ))):
        raise ValueError("RECEIPT_SOURCE_NAMESPACE_DIFFERS")
    if type(namespace_rows) is not list or any(
        not isinstance(row, dict) or type(row.get("object_id")) is not str for row in namespace_rows
    ):
        raise ValueError("RECEIPT_SOURCE_NAMESPACE_DIFFERS")
    bound = {row["object_id"]: row for row in namespace_rows}
    if (len(bound) != len(namespace_rows) or bound.keys() != rows.keys()
            or any(rows[key] != bound[key] for key in retained_extensions.keys() & rows.keys())):
        raise ValueError("RECEIPT_SOURCE_NAMESPACE_DIFFERS")
    prior_answers = {
        owner: rows.get(owner, {}).get("classification", {}).get("RECEIPT") for owner in owners
    }
    if (selected_receipt_source_owners(bound) != selected
            or any(type(answer) is not dict
                   or bound.get(owner, {}).get("classification", {}).get("RECEIPT") != answer
                   for owner, answer in prior_answers.items())):
        raise ValueError("RECEIPT_SOURCE_SELECTED_CELL_DIFFERS")
    graph = namespace.get("consequence_graph")
    namespace_consequences.validate_graph(graph, set(rows))
    if (any(entry["source"] in owners or entry["target"] in owners for entry in graph["edges"])
            or any(entry["object_id"] in owners for entry in graph["effects"])):
        raise ValueError("RECEIPT_SOURCE_CONSEQUENCE_SCOPE_DIFFERS")
    for field in ("instance_checks", "execution_checks"):
        table = namespace.get(field)
        if type(table) is not list or any(
            not isinstance(entry, dict) or type(entry.get("object_id")) is not str
            or entry["object_id"] in owners for entry in table
        ):
            raise ValueError("RECEIPT_SOURCE_NATIVE_SELECTION_DIFFERS:" + field)

    _require_receipt_source_reasons(physical, owners, reason_selection)
    base = EXPERIMENTS_HARDWARE_PARTIAL_PROFILE
    effective = effective_review_document()
    keys = ("object_id", "kind", "specializations", "payload", "operands", "surfaces")
    captured: dict[str, bytes] = {}
    compiled: dict[str, dict[str, Any]] = {}
    for owner in owners:
        review = _RECEIPT_SOURCE_REVIEWS[owner]
        opening = rows[owner]
        prior = prior_answers[owner]
        if owner not in selected and value_digest(prior) != review["opening_answer"]:
            raise ValueError("RECEIPT_SOURCE_OPENING_CELL_DIFFERS:" + owner)
        if (base.canonical_digest != review["base_profile"]
                or effective[owner]["RECEIPT"] != APPLIES
                or BEHAVIOR_OVERLAY[owner]["digest"] != review["behavior_overlay"]):
            raise ValueError("RECEIPT_SOURCE_PROFILE_AUTHORITY_DIFFERS:" + owner)
        for path, (source_owner, identity, seal) in review["sources"].items():
            for context in (rows, bound):
                if (value_digest({name: context.get(source_owner, {}).get(name) for name in keys}) != identity
                        or [key for key, other in context.items()
                            if "file:" + path in other.get("surfaces", ())] != [source_owner]):
                    raise ValueError("RECEIPT_SOURCE_OWNERSHIP_DIFFERS:" + path)
            if files.get(path) != seal:
                raise ValueError("RECEIPT_SOURCE_CENSUS_DIFFERS:" + path)
            if path not in captured:
                captured[path] = _read_review_source(physical, path)
            if "sha256:" + sha256(captured[path]).hexdigest() != seal:
                raise ValueError("RECEIPT_SOURCE_PHYSICAL_BYTES_DIFFERS:" + path)
        original, = (assignment for assignment in base.assignments if assignment.object_id == owner)
        owned = review["owned_path"]
        boundary = review["boundary"]
        if original.expected_owned_paths != (owned,) or any(
            item.kind == "RECEIPT" for item in original.decisions
        ):
            raise ValueError("RECEIPT_SOURCE_ORIGINAL_ASSIGNMENT_DIFFERS:" + owner)
        profile = seal_profile(
            "verifier-" + owner.removeprefix("vstd-") + "-receipt-source-review", 1, boundary,
            (OriginalKindAssignment(
                owner, original.expected_primary, original.expected_owned_paths,
                original.expected_owned_path_set_digest, original.scope_reason,
                tuple(sorted((*original.decisions, OriginalKindDecision(
                    "RECEIPT", APPLIES, boundary, evidence_paths=(owned,),
                )), key=lambda item: item.kind)),
            ),),
        )
        if profile.canonical_digest != review["scoped_profile"]:
            raise ValueError("RECEIPT_SOURCE_PROFILE_DIFFERS:" + owner)
        answer = apply_original_kind_profile(
            physical, {owner: {**opening, "classification": {}, "obligations": {}}}, files,
            profile, source_applies={owner: ("RECEIPT",)}, selected_object_ids=(owner,),
        )[owner]["classification"]["RECEIPT"]
        compact = {**answer, "reason": namespace_consequences.compiled_classification_reason(
            APPLIES, answer["reason"],
        )}
        if (value_digest(compact) != review["compiled_answer"]
                or (owner in selected and prior not in (answer, compact))):
            raise ValueError("RECEIPT_SOURCE_COMPILED_ANSWER_DIFFERS:" + owner)
        compiled[owner] = answer
    for path, data in captured.items():
        if _read_review_source(physical, path) != data:
            raise ValueError("RECEIPT_SOURCE_CLOSING_BYTES_DIFFERS:" + path)
    _require_receipt_source_reasons(physical, owners, reason_selection)
    return compiled




def review_document() -> dict[str, Any]:
    """Return the complete 62-by-25 review without upgrading unknowns."""

    profile_ids = {
        assignment.object_id
        for assignment in EXPERIMENTS_HARDWARE_PARTIAL_PROFILE.assignments
    }
    return {
        row.object_id: {
            "group": row.group,
            "expected_primary": row.expected_primary,
            "expected_owned_paths": list(row.expected_owned_paths),
            "expected_owned_path_set_digest": row.expected_owned_path_set_digest,
            "expected_source_coordinate_digest": row.expected_source_coordinate_digest,
            "scope_reason": row.scope_reason,
            "questions": {
                question.kind: {
                    "status": question.status,
                    "reason": question.reason,
                }
                for question in row.questions
            },
            "partial_profile_digest": (
                EXPERIMENTS_HARDWARE_PARTIAL_PROFILE.canonical_digest
                if row.object_id in profile_ids
                else None
            ),
            "behavior_overlay_digest": BEHAVIOR_OVERLAY[row.object_id]["digest"],
            "claim_boundary": CLAIM_BOUNDARY,
        }
        for row in EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS
    }


__all__ = [
    "BEHAVIOR_OVERLAY",
    "CLAIM_BOUNDARY",
    "EFFECTIVE_TOTALS",
    "EXPERIMENTS_HARDWARE_ORIGINAL_KIND_AUDITS",
    "EXPERIMENTS_HARDWARE_PARTIAL_PROFILE",
    "ExperimentsHardwareOriginalKindAudit",
    "ExperimentsHardwareOriginalKindQuestion",
    "OVERLAY_DOWNGRADE_TOTALS",
    "OVERLAY_TOTALS",
    "PRIOR_OVERLAY_DNE_CLAIMS",
    "UNRESOLVED",
    "current_source_partition",
    "effective_review_document",
    "review_document",
    "validate_source_partition",
]

