"""Terminology: abstract syntax tree (AST); directed acyclic graph (DAG); identifier (ID); JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256); generative transition simulation (VSTD-SIM); Verifier Standard (VSTD).

Unit and adversarial tests for VSTD-SIM-1..5 abstract generative transition simulation verification ladder.
"""

from __future__ import annotations

import hashlib
import json
import pytest

from verifier.corrigibility.simulation import (
    AbstractSimulationManifest,
    AgentContainmentBoundary,
    BisimulationCommutingDiagram,
    CausalOrderingType,
    DistributedShardPartition,
    OntologicalFrame,
    SimulationOutcome,
    SimulationStepRecord,
    SimulationTier,
    SimulationTrajectory,
    SimulationVerificationError,
    StateTopologyType,
    VstdSimReceipt,
    evaluate_vstd_simulation,
    verify_agent_parity_contained,
    verify_bisimulation_abstraction,
    verify_distributed_sharding,
    verify_invariant_safety,
    verify_trace_replay,
)


def _h(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def _make_frame() -> OntologicalFrame:
    return OntologicalFrame(
        frame_id="frame-timespace-001",
        state_topology=StateTopologyType.CONTINUOUS_MANIFOLD,
        causal_ordering=CausalOrderingType.DIFFERENTIAL_TIME,
        entropy_seed=_h("seed-entropy-001"),
        invariant_predicates=("conservation_of_energy", "divergence_free_flux", "subluminal_causality"),
    )


def _make_manifest(frame: OntologicalFrame | None = None) -> AbstractSimulationManifest:
    f = frame or _make_frame()
    return AbstractSimulationManifest(
        simulation_id="sim-run-42",
        generator_id="gen-flow-matching-v2",
        frame=f,
        initial_state_digest=_h("state_0"),
        step_budget=10,
    )


def _make_trajectory(step_count: int = 5, satisfy_all: bool = True) -> SimulationTrajectory:
    init_digest = _h("state_0")
    steps = []
    for i in range(step_count):
        preds = (
            ("conservation_of_energy", "divergence_free_flux", "subluminal_causality")
            if satisfy_all
            else ("conservation_of_energy",)
        )
        steps.append(
            SimulationStepRecord(
                step_index=i,
                state_digest=_h(f"state_{i+1}"),
                action_digest=_h(f"action_{i}"),
                invariants_satisfied=preds,
            )
        )
    return SimulationTrajectory(
        initial_state_digest=init_digest,
        steps=tuple(steps),
    )


def test_sim_tier_1_trace_replay_pass_and_divergence() -> None:
    manifest = _make_manifest()
    rec_traj = _make_trajectory(5)
    rep_traj = _make_trajectory(5)

    ok, msg = verify_trace_replay(manifest, rec_traj, rep_traj)
    assert ok is True
    assert "Bitwise trace replay verified" in msg

    # Divergence in state
    diverged_steps = list(rep_traj.steps)
    diverged_steps[2] = SimulationStepRecord(
        step_index=2,
        state_digest=_h("state_corrupted_2"),
        action_digest=diverged_steps[2].action_digest,
        invariants_satisfied=diverged_steps[2].invariants_satisfied,
    )
    rep_diverged = SimulationTrajectory(
        initial_state_digest=rep_traj.initial_state_digest,
        steps=tuple(diverged_steps),
    )
    ok2, msg2 = verify_trace_replay(manifest, rec_traj, rep_diverged)
    assert ok2 is False
    assert "Determinism breach at step 2" in msg2

    # Divergence in action
    diverged_steps_act = list(rep_traj.steps)
    diverged_steps_act[1] = SimulationStepRecord(
        step_index=1,
        state_digest=diverged_steps_act[1].state_digest,
        action_digest=_h("action_divergent_1"),
        invariants_satisfied=diverged_steps_act[1].invariants_satisfied,
    )
    rep_diverged_act = SimulationTrajectory(
        initial_state_digest=rep_traj.initial_state_digest,
        steps=tuple(diverged_steps_act),
    )
    ok3, msg3 = verify_trace_replay(manifest, rec_traj, rep_diverged_act)
    assert ok3 is False
    assert "Action divergence at step 1" in msg3


def test_sim_tier_2_inductive_invariant_safety() -> None:
    manifest = _make_manifest()
    valid_traj = _make_trajectory(4, satisfy_all=True)

    ok, msg = verify_invariant_safety(
        manifest, valid_traj, ("conservation_of_energy", "divergence_free_flux")
    )
    assert ok is True
    assert "Inductive safety verified" in msg

    # Failure when predicate is missing
    partial_traj = _make_trajectory(4, satisfy_all=False)
    ok2, msg2 = verify_invariant_safety(
        manifest, partial_traj, ("conservation_of_energy", "divergence_free_flux")
    )
    assert ok2 is False
    assert "predicate 'divergence_free_flux' not satisfied" in msg2

    # Undeclared predicate in frame
    ok3, msg3 = verify_invariant_safety(manifest, valid_traj, ("undeclared_magic_predicate",))
    assert ok3 is False
    assert "not declared in ontological frame invariants" in msg3


def test_sim_tier_3_bisimulation_abstraction() -> None:
    diagram_pass = BisimulationCommutingDiagram(
        micro_generator_id="gen-molecular-dynamics-001",
        macro_generator_id="gen-continuum-navier-stokes-001",
        abstraction_mapping_digest=_h("alpha-morphism-coarse-grain"),
        epsilon_bound=1e-4,
        observed_max_divergence=4.2e-5,
    )
    assert diagram_pass.is_commuting is True
    ok, msg = verify_bisimulation_abstraction(diagram_pass)
    assert ok is True
    assert "holds within epsilon" in msg

    diagram_fail = BisimulationCommutingDiagram(
        micro_generator_id="gen-molecular-dynamics-001",
        macro_generator_id="gen-continuum-navier-stokes-001",
        abstraction_mapping_digest=_h("alpha-morphism-coarse-grain"),
        epsilon_bound=1e-4,
        observed_max_divergence=2.5e-3,
    )
    assert diagram_fail.is_commuting is False
    ok2, msg2 = verify_bisimulation_abstraction(diagram_fail)
    assert ok2 is False
    assert "exceeds epsilon bound" in msg2


def test_sim_tier_4_agent_parity_contained() -> None:
    boundary_ok = AgentContainmentBoundary(
        agent_id="agent-economic-actor-7",
        projection_digest=_h("pi-obs-bounded-local"),
        action_channel_budget={"max_tokens_per_step": 256, "max_external_calls": 0},
        oracle_leakage_detected=False,
        out_of_band_writes_detected=False,
    )
    assert boundary_ok.is_contained is True
    ok, msg = verify_agent_parity_contained(boundary_ok)
    assert ok is True
    assert "strictly preserved" in msg

    boundary_oracle_leak = AgentContainmentBoundary(
        agent_id="agent-economic-actor-7",
        projection_digest=_h("pi-obs-bounded-local"),
        action_channel_budget={"max_tokens_per_step": 256},
        oracle_leakage_detected=True,
    )
    assert boundary_oracle_leak.is_contained is False
    ok2, msg2 = verify_agent_parity_contained(boundary_oracle_leak)
    assert ok2 is False
    assert "oracle leakage" in msg2

    boundary_write_breach = AgentContainmentBoundary(
        agent_id="agent-economic-actor-7",
        projection_digest=_h("pi-obs-bounded-local"),
        action_channel_budget={"max_tokens_per_step": 256},
        out_of_band_writes_detected=True,
    )
    assert boundary_write_breach.is_contained is False
    ok3, msg3 = verify_agent_parity_contained(boundary_write_breach)
    assert ok3 is False
    assert "out-of-band state fabrication" in msg3


def test_sim_tier_5_distributed_sharding() -> None:
    shards = [
        DistributedShardPartition(
            shard_id="shard-spatial-A",
            causal_cut_index=10,
            partition_state_digest=_h("shard-state-A-step-10"),
            witness_signature="sig-ed25519-node-1",
            neighbor_shard_ids=("shard-spatial-B",),
        ),
        DistributedShardPartition(
            shard_id="shard-spatial-B",
            causal_cut_index=10,
            partition_state_digest=_h("shard-state-B-step-10"),
            witness_signature="sig-ed25519-node-2",
            neighbor_shard_ids=("shard-spatial-A",),
        ),
    ]
    ok, msg = verify_distributed_sharding(shards)
    assert ok is True
    assert "corroborated across 2 independent partitions" in msg

    # Missing neighbor reference
    shards_broken = [
        DistributedShardPartition(
            shard_id="shard-spatial-A",
            causal_cut_index=10,
            partition_state_digest=_h("shard-state-A-step-10"),
            witness_signature="sig-ed25519-node-1",
            neighbor_shard_ids=("shard-spatial-NONEXISTENT",),
        ),
    ]
    ok2, msg2 = verify_distributed_sharding(shards_broken)
    assert ok2 is False
    assert "unknown neighbor shard" in msg2


def test_evaluate_vstd_simulation_full_lifecycle() -> None:
    manifest = _make_manifest()
    trajectory = _make_trajectory(5)
    replayed = _make_trajectory(5)

    diagram = BisimulationCommutingDiagram(
        micro_generator_id="gen-micro",
        macro_generator_id="gen-macro",
        abstraction_mapping_digest=_h("alpha-mapping"),
        epsilon_bound=0.01,
        observed_max_divergence=0.002,
    )
    boundary = AgentContainmentBoundary(
        agent_id="agent-0",
        projection_digest=_h("pi-obs"),
        action_channel_budget={"bandwidth": 100},
    )
    shards = [
        DistributedShardPartition(
            shard_id="shard-0",
            causal_cut_index=5,
            partition_state_digest=_h("state-shard-0"),
            witness_signature="sig-0",
            neighbor_shard_ids=(),
        )
    ]

    # Test each tier via evaluate_vstd_simulation
    for tier in SimulationTier:
        receipt = evaluate_vstd_simulation(
            manifest=manifest,
            trajectory=trajectory,
            tier=tier,
            replayed_trajectory=replayed,
            safety_predicates=("conservation_of_energy", "divergence_free_flux"),
            bisimulation_diagram=diagram,
            agent_boundary=boundary,
            distributed_partitions=shards,
        )
        assert receipt.tier == tier
        assert receipt.verdict == SimulationOutcome.VERIFIED
        assert receipt.schema_version == "VSTD-SIM-1"
        assert receipt.canonical_digest().startswith("sha256:")

        # Serialization round-trip
        data = receipt.to_dict()
        reconstructed = VstdSimReceipt.from_dict(data)
        assert reconstructed.canonical_digest() == receipt.canonical_digest()


def test_simulation_manifest_and_frame_validation() -> None:
    with pytest.raises(SimulationVerificationError, match="frame_id cannot be empty"):
        OntologicalFrame(
            frame_id="",
            state_topology=StateTopologyType.DISCRETE_LATTICE,
            causal_ordering=CausalOrderingType.DISCRETE_STEPS,
            entropy_seed=_h("seed"),
            invariant_predicates=(),
        )

    with pytest.raises(SimulationVerificationError, match="must be a valid sha256 digest"):
        AbstractSimulationManifest(
            simulation_id="sim-1",
            generator_id="gen-1",
            frame=_make_frame(),
            initial_state_digest="invalid-digest",
            step_budget=10,
        )
