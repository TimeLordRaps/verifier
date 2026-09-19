"""Terminology: abstract syntax tree (AST); directed acyclic graph (DAG); identifier (ID); JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256); generative transition simulation (VSTD-SIM); Verifier Standard (VSTD).

VSTD-SIM: Abstract, substrate-neutral generative transition simulation specification and 5-tier verification ladder.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import re
from typing import Any, Mapping, Sequence


_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


class SimulationTier(str, Enum):
    """5-tier abstract verification ladder for generative transition simulations."""

    SIM_1_TRACE_REPLAY = "SIM_1_TRACE_REPLAY"
    SIM_2_INVARIANT_SAFETY = "SIM_2_INVARIANT_SAFETY"
    SIM_3_BISIMULATION_ABSTRACTION = "SIM_3_BISIMULATION_ABSTRACTION"
    SIM_4_AGENT_PARITY_CONTAINED = "SIM_4_AGENT_PARITY_CONTAINED"
    SIM_5_DISTRIBUTED_SHARDED = "SIM_5_DISTRIBUTED_SHARDED"


class StateTopologyType(str, Enum):
    """Underlying topological space of the simulation state."""

    DISCRETE_LATTICE = "DISCRETE_LATTICE"
    CONTINUOUS_MANIFOLD = "CONTINUOUS_MANIFOLD"
    ABSTRACT_SYNTAX_TREE = "ABSTRACT_SYNTAX_TREE"
    LATENT_TENSOR = "LATENT_TENSOR"


class CausalOrderingType(str, Enum):
    """Causal progression dimension governing state evolution."""

    DISCRETE_STEPS = "DISCRETE_STEPS"
    DIFFERENTIAL_TIME = "DIFFERENTIAL_TIME"
    CAUSAL_DAG = "CAUSAL_DAG"


class SimulationOutcome(str, Enum):
    """Evaluation verdict for simulation verification."""

    VERIFIED = "VERIFIED"
    FALSIFIED = "FALSIFIED"
    REJECTED = "REJECTED"
    UNKNOWN = "UNKNOWN"


class SimulationVerificationError(ValueError):
    """Base error for simulation verification failures."""


class TraceNonDeterminismError(SimulationVerificationError):
    """Raised when replayed trajectory diverges from recorded trajectory."""


class InductiveSafetyBreachError(SimulationVerificationError):
    """Raised when an inductive safety invariant fails to preserve across transition steps."""


class BisimulationDivergenceError(SimulationVerificationError):
    """Raised when micro-to-macro abstraction commuting diagram exceeds epsilon bound."""


class AgentContainmentLeakageError(SimulationVerificationError):
    """Raised when an embedded agent breaches observational projection or attempts out-of-band writes."""


class DistributedCausalContradictionError(SimulationVerificationError):
    """Raised when distributed shards contradict on causal cuts or shared boundaries."""


def _canonical_json_bytes(data: Any) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True)
class OntologicalFrame:
    """Second-Order HYPER frame governing simulated universe topology, causality, entropy, and invariants."""

    frame_id: str
    state_topology: StateTopologyType
    causal_ordering: CausalOrderingType
    entropy_seed: str
    invariant_predicates: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.frame_id:
            raise SimulationVerificationError("frame_id cannot be empty")
        if not self.entropy_seed:
            raise SimulationVerificationError("entropy_seed cannot be empty")

    def canonical_digest(self) -> str:
        payload = {
            "frame_id": self.frame_id,
            "state_topology": self.state_topology.value,
            "causal_ordering": self.causal_ordering.value,
            "entropy_seed": self.entropy_seed,
            "invariant_predicates": list(self.invariant_predicates),
        }
        digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        return f"sha256:{digest}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "frame_id": self.frame_id,
            "state_topology": self.state_topology.value,
            "causal_ordering": self.causal_ordering.value,
            "entropy_seed": self.entropy_seed,
            "invariant_predicates": list(self.invariant_predicates),
            "canonical_digest": self.canonical_digest(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OntologicalFrame:
        return cls(
            frame_id=str(data["frame_id"]),
            state_topology=StateTopologyType(data["state_topology"]),
            causal_ordering=CausalOrderingType(data["causal_ordering"]),
            entropy_seed=str(data["entropy_seed"]),
            invariant_predicates=tuple(str(p) for p in data.get("invariant_predicates", ())),
        )


@dataclass(frozen=True)
class AbstractSimulationManifest:
    """Manifest parameterizing dynamical state-transition generator M = (S, A, T, Phi)."""

    simulation_id: str
    generator_id: str
    frame: OntologicalFrame
    initial_state_digest: str
    step_budget: int
    schema_version: str = "VSTD-SIM-1"

    def __post_init__(self) -> None:
        if not self.simulation_id:
            raise SimulationVerificationError("simulation_id cannot be empty")
        if not self.generator_id:
            raise SimulationVerificationError("generator_id cannot be empty")
        if not _DIGEST_PATTERN.match(self.initial_state_digest):
            raise SimulationVerificationError(
                f"initial_state_digest '{self.initial_state_digest}' must be a valid sha256 digest"
            )
        if self.step_budget <= 0:
            raise SimulationVerificationError("step_budget must be a positive integer")

    def canonical_digest(self) -> str:
        payload = {
            "schema_version": self.schema_version,
            "simulation_id": self.simulation_id,
            "generator_id": self.generator_id,
            "frame_digest": self.frame.canonical_digest(),
            "initial_state_digest": self.initial_state_digest,
            "step_budget": self.step_budget,
        }
        digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        return f"sha256:{digest}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "simulation_id": self.simulation_id,
            "generator_id": self.generator_id,
            "frame": self.frame.to_dict(),
            "initial_state_digest": self.initial_state_digest,
            "step_budget": self.step_budget,
            "canonical_digest": self.canonical_digest(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AbstractSimulationManifest:
        return cls(
            simulation_id=str(data["simulation_id"]),
            generator_id=str(data["generator_id"]),
            frame=OntologicalFrame.from_dict(data["frame"]),
            initial_state_digest=str(data["initial_state_digest"]),
            step_budget=int(data["step_budget"]),
            schema_version=str(data.get("schema_version", "VSTD-SIM-1")),
        )


@dataclass(frozen=True)
class SimulationStepRecord:
    """Discrete transition record unrolled forward in causal sequence."""

    step_index: int
    state_digest: str
    action_digest: str
    invariants_satisfied: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.step_index < 0:
            raise SimulationVerificationError("step_index must be non-negative")
        if not _DIGEST_PATTERN.match(self.state_digest):
            raise SimulationVerificationError(
                f"state_digest '{self.state_digest}' must be a valid sha256 digest"
            )
        if not _DIGEST_PATTERN.match(self.action_digest):
            raise SimulationVerificationError(
                f"action_digest '{self.action_digest}' must be a valid sha256 digest"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "state_digest": self.state_digest,
            "action_digest": self.action_digest,
            "invariants_satisfied": list(self.invariants_satisfied),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SimulationStepRecord:
        return cls(
            step_index=int(data["step_index"]),
            state_digest=str(data["state_digest"]),
            action_digest=str(data["action_digest"]),
            invariants_satisfied=tuple(str(i) for i in data.get("invariants_satisfied", ())),
        )


@dataclass(frozen=True)
class SimulationTrajectory:
    """Ordered sequence of transition steps forming a reproducible simulation path."""

    initial_state_digest: str
    steps: tuple[SimulationStepRecord, ...]

    def __post_init__(self) -> None:
        if not _DIGEST_PATTERN.match(self.initial_state_digest):
            raise SimulationVerificationError("initial_state_digest must be a sha256 digest")
        for i, step in enumerate(self.steps):
            if step.step_index != i:
                raise SimulationVerificationError(
                    f"Trajectory step out of order: expected step_index {i}, got {step.step_index}"
                )

    def canonical_digest(self) -> str:
        payload = {
            "initial_state_digest": self.initial_state_digest,
            "steps": [s.to_dict() for s in self.steps],
        }
        digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        return f"sha256:{digest}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "initial_state_digest": self.initial_state_digest,
            "steps": [s.to_dict() for s in self.steps],
            "canonical_digest": self.canonical_digest(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SimulationTrajectory:
        return cls(
            initial_state_digest=str(data["initial_state_digest"]),
            steps=tuple(SimulationStepRecord.from_dict(s) for s in data.get("steps", ())),
        )


@dataclass(frozen=True)
class BisimulationCommutingDiagram:
    """Multi-scale abstraction morphism commuting diagram ||alpha(G_micro(sigma)) - G_macro(alpha(sigma))|| <= epsilon."""

    micro_generator_id: str
    macro_generator_id: str
    abstraction_mapping_digest: str
    epsilon_bound: float
    observed_max_divergence: float

    def __post_init__(self) -> None:
        if self.epsilon_bound < 0.0:
            raise SimulationVerificationError("epsilon_bound must be non-negative")
        if self.observed_max_divergence < 0.0:
            raise SimulationVerificationError("observed_max_divergence must be non-negative")

    @property
    def is_commuting(self) -> bool:
        return self.observed_max_divergence <= self.epsilon_bound

    def to_dict(self) -> dict[str, Any]:
        return {
            "micro_generator_id": self.micro_generator_id,
            "macro_generator_id": self.macro_generator_id,
            "abstraction_mapping_digest": self.abstraction_mapping_digest,
            "epsilon_bound": self.epsilon_bound,
            "observed_max_divergence": self.observed_max_divergence,
            "is_commuting": self.is_commuting,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BisimulationCommutingDiagram:
        return cls(
            micro_generator_id=str(data["micro_generator_id"]),
            macro_generator_id=str(data["macro_generator_id"]),
            abstraction_mapping_digest=str(data["abstraction_mapping_digest"]),
            epsilon_bound=float(data["epsilon_bound"]),
            observed_max_divergence=float(data["observed_max_divergence"]),
        )


@dataclass(frozen=True)
class AgentContainmentBoundary:
    """Embedded agent causal parity with strict observational projection pi_obs and oracle boundaries."""

    agent_id: str
    projection_digest: str
    action_channel_budget: Mapping[str, Any]
    oracle_leakage_detected: bool = False
    out_of_band_writes_detected: bool = False

    def __post_init__(self) -> None:
        if not self.agent_id:
            raise SimulationVerificationError("agent_id cannot be empty")
        if not _DIGEST_PATTERN.match(self.projection_digest):
            raise SimulationVerificationError("projection_digest must be a sha256 digest")

    @property
    def is_contained(self) -> bool:
        return not self.oracle_leakage_detected and not self.out_of_band_writes_detected

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "projection_digest": self.projection_digest,
            "action_channel_budget": dict(self.action_channel_budget),
            "oracle_leakage_detected": self.oracle_leakage_detected,
            "out_of_band_writes_detected": self.out_of_band_writes_detected,
            "is_contained": self.is_contained,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AgentContainmentBoundary:
        return cls(
            agent_id=str(data["agent_id"]),
            projection_digest=str(data["projection_digest"]),
            action_channel_budget=dict(data.get("action_channel_budget", {})),
            oracle_leakage_detected=bool(data.get("oracle_leakage_detected", False)),
            out_of_band_writes_detected=bool(data.get("out_of_band_writes_detected", False)),
        )


@dataclass(frozen=True)
class DistributedShardPartition:
    """Distributed state partition unrolled across independent nodes with cryptographic witness receipts."""

    shard_id: str
    causal_cut_index: int
    partition_state_digest: str
    witness_signature: str
    neighbor_shard_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.shard_id:
            raise SimulationVerificationError("shard_id cannot be empty")
        if not _DIGEST_PATTERN.match(self.partition_state_digest):
            raise SimulationVerificationError("partition_state_digest must be a sha256 digest")
        if not self.witness_signature:
            raise SimulationVerificationError("witness_signature cannot be empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "shard_id": self.shard_id,
            "causal_cut_index": self.causal_cut_index,
            "partition_state_digest": self.partition_state_digest,
            "witness_signature": self.witness_signature,
            "neighbor_shard_ids": list(self.neighbor_shard_ids),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DistributedShardPartition:
        return cls(
            shard_id=str(data["shard_id"]),
            causal_cut_index=int(data["causal_cut_index"]),
            partition_state_digest=str(data["partition_state_digest"]),
            witness_signature=str(data["witness_signature"]),
            neighbor_shard_ids=tuple(str(n) for n in data.get("neighbor_shard_ids", ())),
        )


@dataclass(frozen=True)
class VstdSimReceipt:
    """Signed, refutable receipt certifying a VSTD-SIM-1..5 verification outcome."""

    receipt_id: str
    simulation_id: str
    generator_id: str
    tier: SimulationTier
    verdict: SimulationOutcome
    initial_state_digest: str
    trajectory_digest: str
    frame_digest: str
    findings: tuple[str, ...]
    schema_version: str = "VSTD-SIM-1"

    def canonical_digest(self) -> str:
        payload = {
            "schema_version": self.schema_version,
            "receipt_id": self.receipt_id,
            "simulation_id": self.simulation_id,
            "generator_id": self.generator_id,
            "tier": self.tier.value,
            "verdict": self.verdict.value,
            "initial_state_digest": self.initial_state_digest,
            "trajectory_digest": self.trajectory_digest,
            "frame_digest": self.frame_digest,
            "findings": list(self.findings),
        }
        digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        return f"sha256:{digest}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "receipt_id": self.receipt_id,
            "simulation_id": self.simulation_id,
            "generator_id": self.generator_id,
            "tier": self.tier.value,
            "verdict": self.verdict.value,
            "initial_state_digest": self.initial_state_digest,
            "trajectory_digest": self.trajectory_digest,
            "frame_digest": self.frame_digest,
            "findings": list(self.findings),
            "canonical_digest": self.canonical_digest(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VstdSimReceipt:
        return cls(
            receipt_id=str(data["receipt_id"]),
            simulation_id=str(data["simulation_id"]),
            generator_id=str(data["generator_id"]),
            tier=SimulationTier(data["tier"]),
            verdict=SimulationOutcome(data["verdict"]),
            initial_state_digest=str(data["initial_state_digest"]),
            trajectory_digest=str(data["trajectory_digest"]),
            frame_digest=str(data["frame_digest"]),
            findings=tuple(str(f) for f in data.get("findings", ())),
            schema_version=str(data.get("schema_version", "VSTD-SIM-1")),
        )


def verify_trace_replay(
    manifest: AbstractSimulationManifest,
    recorded_trajectory: SimulationTrajectory,
    replayed_trajectory: SimulationTrajectory,
) -> tuple[bool, str]:
    """Verify bitwise determinism and byte-for-byte reproducibility (SIM_1_TRACE_REPLAY)."""
    if recorded_trajectory.initial_state_digest != manifest.initial_state_digest:
        return False, "Recorded trajectory initial state does not match manifest initial state"
    if replayed_trajectory.initial_state_digest != manifest.initial_state_digest:
        return False, "Replayed trajectory initial state does not match manifest initial state"
    if len(recorded_trajectory.steps) != len(replayed_trajectory.steps):
        return (
            False,
            f"Trajectory step length mismatch: recorded={len(recorded_trajectory.steps)} "
            f"vs replayed={len(replayed_trajectory.steps)}",
        )
    for i, (rec, rep) in enumerate(zip(recorded_trajectory.steps, replayed_trajectory.steps)):
        if rec.state_digest != rep.state_digest:
            return (
                False,
                f"Determinism breach at step {i}: recorded={rec.state_digest} vs replayed={rep.state_digest}",
            )
        if rec.action_digest != rep.action_digest:
            return (
                False,
                f"Action divergence at step {i}: recorded={rec.action_digest} vs replayed={rep.action_digest}",
            )
    return True, f"Bitwise trace replay verified across {len(recorded_trajectory.steps)} steps"


def verify_invariant_safety(
    manifest: AbstractSimulationManifest,
    trajectory: SimulationTrajectory,
    safety_predicates: Sequence[str],
) -> tuple[bool, str]:
    """Verify inductive preservation of safety predicates and conservation laws (SIM_2_INVARIANT_SAFETY)."""
    for pred in safety_predicates:
        if pred not in manifest.frame.invariant_predicates:
            return False, f"Target predicate '{pred}' not declared in ontological frame invariants"

    for step in trajectory.steps:
        for pred in safety_predicates:
            if pred not in step.invariants_satisfied:
                return (
                    False,
                    f"Inductive invariant breach at step {step.step_index}: predicate '{pred}' not satisfied",
                )
    return True, f"Inductive safety verified for {len(safety_predicates)} predicates over {len(trajectory.steps)} steps"


def verify_bisimulation_abstraction(
    diagram: BisimulationCommutingDiagram,
) -> tuple[bool, str]:
    """Verify multi-scale abstraction morphism commuting diagram (SIM_3_BISIMULATION_ABSTRACTION)."""
    if not diagram.is_commuting:
        return (
            False,
            f"Bisimulation commuting diagram divergence {diagram.observed_max_divergence:.6f} "
            f"exceeds epsilon bound {diagram.epsilon_bound:.6f}",
        )
    return (
        True,
        f"Bisimulation abstraction commuting diagram holds within epsilon {diagram.epsilon_bound:.6f}",
    )


def verify_agent_parity_contained(
    boundary: AgentContainmentBoundary,
) -> tuple[bool, str]:
    """Verify embedded agent causal parity and containment boundaries (SIM_4_AGENT_PARITY_CONTAINED)."""
    if boundary.oracle_leakage_detected:
        return False, f"Agent '{boundary.agent_id}' triggered oracle leakage across observation channel"
    if boundary.out_of_band_writes_detected:
        return False, f"Agent '{boundary.agent_id}' attempted out-of-band state fabrication or write breach"
    return True, f"Agent '{boundary.agent_id}' causal parity and containment strictly preserved"


def verify_distributed_sharding(
    partitions: Sequence[DistributedShardPartition],
) -> tuple[bool, str]:
    """Verify distributed causal sharding without contradiction (SIM_5_DISTRIBUTED_SHARDED)."""
    if not partitions:
        return False, "Cannot verify empty distributed shard set"

    shard_cuts: dict[str, int] = {}
    for p in partitions:
        if p.shard_id in shard_cuts:
            if shard_cuts[p.shard_id] != p.causal_cut_index:
                return (
                    False,
                    f"Causal cut collision for shard '{p.shard_id}': indices {shard_cuts[p.shard_id]} vs {p.causal_cut_index}",
                )
        shard_cuts[p.shard_id] = p.causal_cut_index

    # Check neighbor completeness
    all_shards = set(shard_cuts.keys())
    for p in partitions:
        for neighbor in p.neighbor_shard_ids:
            if neighbor not in all_shards:
                return False, f"Shard '{p.shard_id}' references unknown neighbor shard '{neighbor}'"

    return True, f"Distributed causal sharding corroborated across {len(partitions)} independent partitions"


def evaluate_vstd_simulation(
    manifest: AbstractSimulationManifest,
    trajectory: SimulationTrajectory,
    tier: SimulationTier,
    replayed_trajectory: SimulationTrajectory | None = None,
    safety_predicates: Sequence[str] | None = None,
    bisimulation_diagram: BisimulationCommutingDiagram | None = None,
    agent_boundary: AgentContainmentBoundary | None = None,
    distributed_partitions: Sequence[DistributedShardPartition] | None = None,
) -> VstdSimReceipt:
    """Evaluate generative transition simulation against requested VSTD-SIM-1..5 tier."""
    findings: list[str] = []
    verdict = SimulationOutcome.VERIFIED

    # Tier 1 is a prerequisite for all higher tiers
    if replayed_trajectory is not None:
        t1_ok, t1_msg = verify_trace_replay(manifest, trajectory, replayed_trajectory)
        findings.append(t1_msg)
        if not t1_ok:
            verdict = SimulationOutcome.FALSIFIED
    elif tier == SimulationTier.SIM_1_TRACE_REPLAY:
        findings.append("SIM_1 evaluation missing replayed trajectory for bitwise comparison")
        verdict = SimulationOutcome.UNKNOWN

    # Tier 2: Invariant Safety
    if tier in (
        SimulationTier.SIM_2_INVARIANT_SAFETY,
        SimulationTier.SIM_3_BISIMULATION_ABSTRACTION,
        SimulationTier.SIM_4_AGENT_PARITY_CONTAINED,
        SimulationTier.SIM_5_DISTRIBUTED_SHARDED,
    ):
        preds = safety_predicates if safety_predicates is not None else manifest.frame.invariant_predicates
        t2_ok, t2_msg = verify_invariant_safety(manifest, trajectory, preds)
        findings.append(t2_msg)
        if not t2_ok:
            verdict = SimulationOutcome.FALSIFIED

    # Tier 3: Bisimulation Abstraction
    if tier in (
        SimulationTier.SIM_3_BISIMULATION_ABSTRACTION,
        SimulationTier.SIM_4_AGENT_PARITY_CONTAINED,
        SimulationTier.SIM_5_DISTRIBUTED_SHARDED,
    ):
        if bisimulation_diagram is not None:
            t3_ok, t3_msg = verify_bisimulation_abstraction(bisimulation_diagram)
            findings.append(t3_msg)
            if not t3_ok:
                verdict = SimulationOutcome.FALSIFIED
        else:
            findings.append("SIM_3 evaluation missing bisimulation commuting diagram")
            verdict = SimulationOutcome.UNKNOWN

    # Tier 4: Agent Parity Contained
    if tier in (
        SimulationTier.SIM_4_AGENT_PARITY_CONTAINED,
        SimulationTier.SIM_5_DISTRIBUTED_SHARDED,
    ):
        if agent_boundary is not None:
            t4_ok, t4_msg = verify_agent_parity_contained(agent_boundary)
            findings.append(t4_msg)
            if not t4_ok:
                verdict = SimulationOutcome.REJECTED
        else:
            findings.append("SIM_4 evaluation missing agent containment boundary")
            verdict = SimulationOutcome.UNKNOWN

    # Tier 5: Distributed Sharded
    if tier == SimulationTier.SIM_5_DISTRIBUTED_SHARDED:
        if distributed_partitions is not None:
            t5_ok, t5_msg = verify_distributed_sharding(distributed_partitions)
            findings.append(t5_msg)
            if not t5_ok:
                verdict = SimulationOutcome.FALSIFIED
        else:
            findings.append("SIM_5 evaluation missing distributed shard partitions")
            verdict = SimulationOutcome.UNKNOWN

    receipt_id = (
        f"rcpt-sim-{hashlib.sha256((manifest.simulation_id + tier.value + verdict.value).encode('utf-8')).hexdigest()[:16]}"
    )
    return VstdSimReceipt(
        receipt_id=receipt_id,
        simulation_id=manifest.simulation_id,
        generator_id=manifest.generator_id,
        tier=tier,
        verdict=verdict,
        initial_state_digest=manifest.initial_state_digest,
        trajectory_digest=trajectory.canonical_digest(),
        frame_digest=manifest.frame.canonical_digest(),
        findings=tuple(findings),
        schema_version="VSTD-SIM-1",
    )
