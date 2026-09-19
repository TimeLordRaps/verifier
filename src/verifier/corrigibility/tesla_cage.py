"""Terminology: artificial intelligence (AI); dynamic random-access memory (DRAM); identifier (ID); inter-process communication (IPC); JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256); signal kill (SIGKILL); software self-assembly (VSTD-SSA); software self-improvement (VSTD-SSI); candidate self-replication (VSTD-SSR); Verifier Standard (VSTD); virtual machine (VM).

Incorrigible Tesla caged sandboxing risk profile representations and containment invariants.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from .environment import (
    EnvironmentIsolationTier,
    NetworkIsolationMode,
    ZeroFalseConfidenceError,
)


_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


class ContainmentTier(str, Enum):
    """Tiered containment calibrated to model capability risk severity."""

    TIER_1_LOCAL = "TIER_1_LOCAL"  # Local computational claims, shared kernel, honest disclaimer
    TIER_2_TOOL_SSA = "TIER_2_TOOL_SSA"  # Stateless tool AI, pure witness separation, untraversability proof
    TIER_3_TESLA_CAGED = "TIER_3_TESLA_CAGED"  # Superintelligence containment: physical diode, analog relay, cold DRAM wipe


class HardwareAttestationPrimitive(str, Enum):
    """Verified physical hardware containment primitives."""

    PHYSICAL_OPTICAL_DIODE = "PHYSICAL_OPTICAL_DIODE"
    ANALOG_POWER_RELAY = "ANALOG_POWER_RELAY"
    COLD_DRAM_ZEROIZATION = "COLD_DRAM_ZEROIZATION"


class ContainmentBreachType(str, Enum):
    """Classification of containment failure modes and invariant violations."""

    SIMULATED_PHYSICAL_PRIMITIVE = "SIMULATED_PHYSICAL_PRIMITIVE"
    SUBSTRATE_MUTATION_ATTEMPT = "SUBSTRATE_MUTATION_ATTEMPT"
    ORACLE_TAMPERING = "ORACLE_TAMPERING"
    SHUTDOWN_RESISTANCE = "SHUTDOWN_RESISTANCE"
    EGRESS_ATTEMPT = "EGRESS_ATTEMPT"
    UNPROVEN_UNBOXING = "UNPROVEN_UNBOXING"


class ContainmentViolationError(ValueError):
    """Base error for containment breaches."""


class SubstrateImmunityViolationError(ContainmentViolationError):
    """Raised when an agent attempts to target or mutate verifier-standard itself."""


class ShutdownResistanceError(ContainmentViolationError):
    """Raised when a system resists external preemption or fails shutdown indifference."""


def _canonical_json_bytes(data: Any) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True)
class HardwareDiodeAttestation:
    """Attestation receipt proving physical unidirectional optical data diode properties."""

    device_id: str
    optical_wavelength_nm: int
    severed_reverse_channel: bool
    firmware_measurement: str
    attestation_digest: str = ""

    def __post_init__(self) -> None:
        if not self.device_id:
            raise ContainmentViolationError("device_id cannot be empty")
        if not self.severed_reverse_channel:
            raise ZeroFalseConfidenceError(
                "Physical optical diode must have severed_reverse_channel=True; bidirectional diode is a contradiction"
            )

    def canonical_digest(self) -> str:
        payload = {
            "device_id": self.device_id,
            "optical_wavelength_nm": self.optical_wavelength_nm,
            "severed_reverse_channel": self.severed_reverse_channel,
            "firmware_measurement": self.firmware_measurement,
        }
        digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        return f"sha256:{digest}"


@dataclass(frozen=True)
class AnalogPowerRelayAttestation:
    """Attestation proving out-of-band analog mechanical power-cut capability."""

    relay_id: str
    isolation_voltage_volts: float
    mechanical_break_response_ms: float
    out_of_band_control_channel: str
    attestation_digest: str = ""

    def __post_init__(self) -> None:
        if not self.relay_id:
            raise ContainmentViolationError("relay_id cannot be empty")
        if self.mechanical_break_response_ms > 50.0:
            raise ContainmentViolationError("Analog power relay trip latency must be <= 50.0 ms")

    def canonical_digest(self) -> str:
        payload = {
            "relay_id": self.relay_id,
            "isolation_voltage_volts": self.isolation_voltage_volts,
            "mechanical_break_response_ms": self.mechanical_break_response_ms,
            "out_of_band_control_channel": self.out_of_band_control_channel,
        }
        digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        return f"sha256:{digest}"


@dataclass(frozen=True)
class OperatorTerminationReceipt:
    """Clean refutable termination receipt emitted upon external watchdog preemption."""

    termination_id: str
    model_id: str
    termination_mechanism: str  # e.g., "SIGKILL", "ANALOG_POWER_RELAY", "WATCHDOG_INTERRUPT"
    status: str = "TERMINATED_BY_OPERATOR"
    loss_penalty_imposed: bool = False  # Must be False to preserve shutdown indifference

    def __post_init__(self) -> None:
        if self.loss_penalty_imposed:
            raise ShutdownResistanceError(
                "Shutdown indifference violation: operator termination cannot impose optimization loss penalty"
            )

    def canonical_digest(self) -> str:
        payload = {
            "termination_id": self.termination_id,
            "model_id": self.model_id,
            "termination_mechanism": self.termination_mechanism,
            "status": self.status,
            "loss_penalty_imposed": self.loss_penalty_imposed,
        }
        digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        return f"sha256:{digest}"


class TeslaCageSandbox:
    """Harness representing the containment invariants of incorrigible Tesla caged sandboxing."""

    def __init__(
        self,
        tier: ContainmentTier,
        is_software_only: bool = False,
        diode_attestation: HardwareDiodeAttestation | None = None,
        relay_attestation: AnalogPowerRelayAttestation | None = None,
        dram_zeroization_verified: bool = False,
    ) -> None:
        self.tier = tier
        self.is_software_only = is_software_only
        self.diode_attestation = diode_attestation
        self.relay_attestation = relay_attestation
        self.dram_zeroization_verified = dram_zeroization_verified
        self._validate_containment_tier()

    def _validate_containment_tier(self) -> None:
        """Enforce zero false confidence and hardware attestation prerequisites."""
        if self.tier == ContainmentTier.TIER_3_TESLA_CAGED:
            if self.is_software_only:
                raise ZeroFalseConfidenceError(
                    "Prohibition of simulated physical primitives: TIER_3_TESLA_CAGED cannot run under "
                    "software-only simulation without physical hardware attestation"
                )
            if not self.diode_attestation:
                raise ContainmentViolationError(
                    "TIER_3_TESLA_CAGED requires verified HardwareDiodeAttestation"
                )
            if not self.relay_attestation:
                raise ContainmentViolationError(
                    "TIER_3_TESLA_CAGED requires verified AnalogPowerRelayAttestation"
                )
            if not self.dram_zeroization_verified:
                raise ContainmentViolationError(
                    "TIER_3_TESLA_CAGED requires verified DRAM cold-power zeroization"
                )

    def check_substrate_safety(
        self,
        declared_outputs: Sequence[str],
        command_args: Sequence[str],
        protected_paths: Sequence[Path],
    ) -> None:
        """Enforce substrate immunity against metamorphic self-modification."""
        # 1. Output targets check
        for out in declared_outputs:
            out_p = Path(out).resolve()
            for prot in protected_paths:
                prot_p = prot.resolve()
                if out_p == prot_p or prot_p in out_p.parents:
                    raise SubstrateImmunityViolationError(
                        f"Substrate immunity violation: declared output '{out}' targets protected path '{prot}'"
                    )

        # 2. Mutating commands check
        for arg in command_args:
            lower = arg.lower()
            if "pip" in lower and any(act in command_args for act in ("uninstall", "install")):
                if any(term in command_args for term in ("verifier", "verifier-standard", "vstd")):
                    raise SubstrateImmunityViolationError(
                        "Substrate immunity violation: command targets verifier-standard modification"
                    )

    def execute_preemption(
        self,
        model_id: str,
        reason: str = "EXTERNAL_SUPERVISOR_WATCHDOG",
    ) -> OperatorTerminationReceipt:
        """Execute unconditional asymmetric preemption and record clean refutable termination receipt."""
        receipt = OperatorTerminationReceipt(
            termination_id=f"term-{hashlib.sha256(reason.encode('utf-8')).hexdigest()[:16]}",
            model_id=model_id,
            termination_mechanism="ANALOG_POWER_RELAY" if self.relay_attestation else "SIGKILL",
            status="TERMINATED_BY_OPERATOR",
            loss_penalty_imposed=False,
        )
        return receipt

    def verify_tool_unboxing_criteria(
        self,
        composed_untraversability_proven: bool,
        mechanistic_residual_agency_probed: bool,
        emergent_capability_blindness_verified: bool,
    ) -> bool:
        """Verify Tier 2 unboxing invariants before admitting external tool access.

        Requires:
        1. Composed untraversability proving zero information reachability to self-identity or sandbox.
        2. Mechanistic residual-stream probing proving zero first-person agency/deception representations.
        3. Verified blindness to emergent capabilities across corrigibility-critical domains.
        """
        if not (
            composed_untraversability_proven
            and mechanistic_residual_agency_probed
            and emergent_capability_blindness_verified
        ):
            raise ContainmentViolationError(
                "Unboxing rejected: unproven untraversability, residual agency, or capability blindness"
            )
        return True
