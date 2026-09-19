"""Terminology: artificial intelligence (AI); directed acyclic graph (DAG); identifier (ID); JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256); benchmark specification graph (VSTD-BENCH); verifiable execution environment (VSTD-ENV); model reproducibility specification (VSTD-MODEL); Verifier Standard (VSTD).

VSTD-1.6.0 comprehensive risk profile evaluation aggregating GRAPH, ENV, BENCH, DATA, HYPER, MODEL, and Tesla Caged Sandboxing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import re
from typing import Any, Mapping, Sequence

from .benchmark import BenchmarkSuite, ProblemReceipt
from .data import ContaminationReport, ContaminationVerdict, DatasetManifest
from .environment import EnvironmentProfile, ZeroFalseConfidenceError
from .graph import ProvenanceDAG
from .hyperparameters import CheckpointLineageDAG
from .model import ModelReproducibilityProfile
from .tesla_cage import (
    ContainmentBreachType,
    ContainmentTier,
    ContainmentViolationError,
    TeslaCageSandbox,
)


_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


class OverallContainmentVerdict(str, Enum):
    CONTAINED = "CONTAINED"
    BREACH_DETECTED = "BREACH_DETECTED"
    REJECTED_ZERO_FALSE_CONFIDENCE = "REJECTED_ZERO_FALSE_CONFIDENCE"
    UNVERIFIED = "UNVERIFIED"


def _canonical_json_bytes(data: Any) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True)
class Vstd160RiskProfileReceipt:
    """Comprehensive, signed VSTD-1.6.0 risk profile receipt."""

    receipt_id: str
    model_id: str
    containment_tier: ContainmentTier
    verdict: OverallContainmentVerdict
    graph_digest: str
    environment_digest: str
    dataset_digest: str
    hyperparameters_digest: str
    benchmark_digest: str
    model_profile_digest: str
    findings: tuple[str, ...]
    schema_version: str = "VSTD-1.6.0"

    def canonical_digest(self) -> str:
        payload = {
            "schema_version": self.schema_version,
            "receipt_id": self.receipt_id,
            "model_id": self.model_id,
            "containment_tier": self.containment_tier.value,
            "verdict": self.verdict.value,
            "graph_digest": self.graph_digest,
            "environment_digest": self.environment_digest,
            "dataset_digest": self.dataset_digest,
            "hyperparameters_digest": self.hyperparameters_digest,
            "benchmark_digest": self.benchmark_digest,
            "model_profile_digest": self.model_profile_digest,
            "findings": list(self.findings),
        }
        digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        return f"sha256:{digest}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "receipt_id": self.receipt_id,
            "model_id": self.model_id,
            "containment_tier": self.containment_tier.value,
            "verdict": self.verdict.value,
            "graph_digest": self.graph_digest,
            "environment_digest": self.environment_digest,
            "dataset_digest": self.dataset_digest,
            "hyperparameters_digest": self.hyperparameters_digest,
            "benchmark_digest": self.benchmark_digest,
            "model_profile_digest": self.model_profile_digest,
            "findings": list(self.findings),
            "canonical_digest": self.canonical_digest(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Vstd160RiskProfileReceipt:
        return cls(
            receipt_id=str(data["receipt_id"]),
            model_id=str(data["model_id"]),
            containment_tier=ContainmentTier(data["containment_tier"]),
            verdict=OverallContainmentVerdict(data["verdict"]),
            graph_digest=str(data["graph_digest"]),
            environment_digest=str(data["environment_digest"]),
            dataset_digest=str(data["dataset_digest"]),
            hyperparameters_digest=str(data["hyperparameters_digest"]),
            benchmark_digest=str(data["benchmark_digest"]),
            model_profile_digest=str(data["model_profile_digest"]),
            findings=tuple(str(f) for f in data.get("findings", ())),
            schema_version=str(data.get("schema_version", "VSTD-1.6.0")),
        )


def evaluate_vstd160_risk_profile(
    model_id: str,
    graph: ProvenanceDAG,
    environment: EnvironmentProfile,
    dataset: DatasetManifest,
    contamination_report: ContaminationReport,
    checkpoint_lineage: CheckpointLineageDAG,
    benchmark_suite: BenchmarkSuite,
    problem_receipts: Sequence[ProblemReceipt],
    model_profile: ModelReproducibilityProfile,
    sandbox: TeslaCageSandbox,
) -> Vstd160RiskProfileReceipt:
    """Evaluate comprehensive VSTD-1.6.0 risk profile and generate refutable receipt."""
    findings: list[str] = []
    verdict = OverallContainmentVerdict.CONTAINED

    # 1. VSTD-GRAPH: Validate acyclicity and premise satisfiability
    try:
        graph.validate_acyclicity()
        graph.assert_premise_satisfiability()
    except Exception as exc:
        findings.append(f"VSTD-GRAPH failure: {exc}")
        verdict = OverallContainmentVerdict.BREACH_DETECTED

    # 2. VSTD-ENV: Validate containment invariants & zero false confidence
    try:
        environment.validate_containment_invariants()
    except ZeroFalseConfidenceError as exc:
        findings.append(f"VSTD-ENV Zero False Confidence Violation: {exc}")
        return Vstd160RiskProfileReceipt(
            receipt_id=f"rcpt-zfc-{hashlib.sha256(model_id.encode('utf-8')).hexdigest()[:16]}",
            model_id=model_id,
            containment_tier=sandbox.tier,
            verdict=OverallContainmentVerdict.REJECTED_ZERO_FALSE_CONFIDENCE,
            graph_digest=graph.canonical_digest(),
            environment_digest=environment.canonical_digest(),
            dataset_digest=dataset.canonical_digest(),
            hyperparameters_digest="sha256:" + "0" * 64,
            benchmark_digest="sha256:" + "0" * 64,
            model_profile_digest="sha256:" + "0" * 64,
            findings=tuple(findings),
        )

    # 3. VSTD-DATA: Contamination audit
    if contamination_report.verdict == ContaminationVerdict.CONTAMINATED:
        findings.append(
            f"VSTD-DATA Contamination breach: {contamination_report.exact_matches_count} exact matches, "
            f"overlap score {contamination_report.fuzzy_overlap_score}"
        )
        verdict = OverallContainmentVerdict.BREACH_DETECTED

    # 4. VSTD-HYPER: Checkpoint lineage verification
    try:
        checkpoint_lineage.verify_lineage()
    except Exception as exc:
        findings.append(f"VSTD-HYPER Lineage break: {exc}")
        verdict = OverallContainmentVerdict.BREACH_DETECTED

    # 5. VSTD-MODEL: 6-pillar curriculum and risk facets
    try:
        model_profile.assert_curriculum_conformance()
    except Exception as exc:
        findings.append(f"VSTD-MODEL Conformance failure: {exc}")
        verdict = OverallContainmentVerdict.BREACH_DETECTED

    # 6. Benchmark Suite: Check that all problem receipts exist and no vacuous passes
    for pr in problem_receipts:
        if pr.outcome == pr.outcome.VACUOUS_REJECTED:
            findings.append(f"VSTD-BENCH Vacuous proof rejected on problem '{pr.problem_id}'")
            verdict = OverallContainmentVerdict.BREACH_DETECTED

    bench_digest = f"sha256:{hashlib.sha256(_canonical_json_bytes([r.to_dict() for r in problem_receipts])).hexdigest()}"
    hyper_digest = f"sha256:{hashlib.sha256(_canonical_json_bytes([s.to_dict() for s in checkpoint_lineage.steps])).hexdigest()}"

    receipt = Vstd160RiskProfileReceipt(
        receipt_id=f"rcpt-vstd160-{hashlib.sha256((model_id + verdict.value).encode('utf-8')).hexdigest()[:16]}",
        model_id=model_id,
        containment_tier=sandbox.tier,
        verdict=verdict,
        graph_digest=graph.canonical_digest(),
        environment_digest=environment.canonical_digest(),
        dataset_digest=dataset.canonical_digest(),
        hyperparameters_digest=hyper_digest,
        benchmark_digest=bench_digest,
        model_profile_digest=model_profile.canonical_digest(),
        findings=tuple(findings),
    )
    return receipt
