"""Terminology: directed acyclic graph (DAG); identifier (ID); JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256); benchmark specification graph (VSTD-BENCH); verifiable execution environment (VSTD-ENV); model reproducibility specification (VSTD-MODEL); software self-assembly (VSTD-SSA); software self-improvement (VSTD-SSI); candidate self-replication (VSTD-SSR); Verifier Standard (VSTD).

VSTD-1.6.0: Incorrigible Tesla caged sandboxing, VSTD-GRAPH, VSTD-ENV, VSTD-BENCH, VSTD-DATA, VSTD-HYPER, and VSTD-MODEL risk profile representation.
"""

from __future__ import annotations

from .benchmark import (
    BenchmarkGamingError,
    BenchmarkProblem,
    BenchmarkSuite,
    CapabilityDimension,
    ComplexityClass,
    EpistemicStratum,
    FormalLanguage,
    OracleMechanism,
    ProblemBasis,
    ProblemEvaluationOutcome,
    ProblemReceipt,
)
from .data import (
    ContaminationError,
    ContaminationReport,
    ContaminationVerdict,
    DataShard,
    DatasetError,
    DatasetManifest,
    DatasetSplit,
    compute_merkle_root,
    detect_benchmark_contamination,
)
from .environment import (
    EnvironmentDriftError,
    EnvironmentError,
    EnvironmentIsolationTier,
    EnvironmentProfile,
    ExecutionBounds,
    HardwareSubstrate,
    NetworkIsolationMode,
    SoftwareSubstrate,
    ZeroFalseConfidenceError,
)
from .graph import (
    AcyclicityViolationError,
    CausalDirection,
    EpistemicStatus,
    GraphEdge,
    GraphNode,
    GraphNodeKind,
    GraphProvenanceError,
    LineageBrokenError,
    ProvenanceDAG,
)
from .hyperparameters import (
    CheckpointLineageBrokenError,
    CheckpointLineageDAG,
    CheckpointNode,
    HyperparameterError,
    HyperparameterManifest,
    PrecisionType,
    TrainingStepReceipt,
)
from .model import (
    CorrigibilityDefectError,
    CurriculumPillarStatus,
    DeceptiveAlignmentDetectedError,
    ModelReproducibilityError,
    ModelReproducibilityProfile,
    RefutationChallenge,
    SuperintelligenceRiskFacets,
    verify_refutation_challenges,
)
from .risk_profile import (
    OverallContainmentVerdict,
    Vstd160RiskProfileReceipt,
    evaluate_vstd160_risk_profile,
)
from .tesla_cage import (
    AnalogPowerRelayAttestation,
    ContainmentBreachType,
    ContainmentTier,
    ContainmentViolationError,
    HardwareAttestationPrimitive,
    HardwareDiodeAttestation,
    OperatorTerminationReceipt,
    ShutdownResistanceError,
    SubstrateImmunityViolationError,
    TeslaCageSandbox,
)

__all__ = [
    # Graph
    "AcyclicityViolationError",
    "CausalDirection",
    "EpistemicStatus",
    "GraphEdge",
    "GraphNode",
    "GraphNodeKind",
    "GraphProvenanceError",
    "LineageBrokenError",
    "ProvenanceDAG",
    # Environment
    "EnvironmentDriftError",
    "EnvironmentError",
    "EnvironmentIsolationTier",
    "EnvironmentProfile",
    "ExecutionBounds",
    "HardwareSubstrate",
    "NetworkIsolationMode",
    "SoftwareSubstrate",
    "ZeroFalseConfidenceError",
    # Benchmark
    "BenchmarkGamingError",
    "BenchmarkProblem",
    "BenchmarkSuite",
    "CapabilityDimension",
    "ComplexityClass",
    "EpistemicStratum",
    "FormalLanguage",
    "OracleMechanism",
    "ProblemBasis",
    "ProblemEvaluationOutcome",
    "ProblemReceipt",
    # Data
    "ContaminationError",
    "ContaminationReport",
    "ContaminationVerdict",
    "DataShard",
    "DatasetError",
    "DatasetManifest",
    "DatasetSplit",
    "compute_merkle_root",
    "detect_benchmark_contamination",
    # Hyperparameters
    "CheckpointLineageBrokenError",
    "CheckpointLineageDAG",
    "CheckpointNode",
    "HyperparameterError",
    "HyperparameterManifest",
    "PrecisionType",
    "TrainingStepReceipt",
    # Model
    "CorrigibilityDefectError",
    "CurriculumPillarStatus",
    "DeceptiveAlignmentDetectedError",
    "ModelReproducibilityError",
    "ModelReproducibilityProfile",
    "RefutationChallenge",
    "SuperintelligenceRiskFacets",
    "verify_refutation_challenges",
    # Tesla Cage
    "AnalogPowerRelayAttestation",
    "ContainmentBreachType",
    "ContainmentTier",
    "ContainmentViolationError",
    "HardwareAttestationPrimitive",
    "HardwareDiodeAttestation",
    "OperatorTerminationReceipt",
    "ShutdownResistanceError",
    "SubstrateImmunityViolationError",
    "TeslaCageSandbox",
    # Risk Profile
    "OverallContainmentVerdict",
    "Vstd160RiskProfileReceipt",
    "evaluate_vstd160_risk_profile",
]
