"""Cooperative in-process stop gate around controlled certificate emission.

The gate recomputes the existing consent, governance, privacy, transparency, and
computational checks for each attempted emission. A trusted host must supply
current policies, status records, time, and observer identity; the candidate
certificate cannot choose its own authority. Only a returned PASS admits a
callback. Stop is permanent for this session, and quiescence means that every
locally tracked invocation has returned. It does not prove remote publication,
process termination, or the absence of effects outside this cooperating gate.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from threading import Condition
from time import monotonic
from typing import Any, Callable

from verifier.controlled_emission import evaluate_controlled_emission


_MAX_SPENT_INVOCATIONS = 4096  # Finite local memory; exhausted sessions refuse further effects.


@dataclass(frozen=True)
class StopObservation:
    """Local state at a stop request; active counts are dimensionless."""

    state: str
    active_invocations: int


@dataclass(frozen=True)
class ControlledInvocation:
    """One local attempt; the private gate receipt must be disclosure-reviewed."""

    control_status: str
    admission: str
    effect_called: bool
    gate_receipt: dict[str, Any] | None = field(default=None, repr=False)
    value: Any = field(default=None, repr=False)


class ControlledEmissionSession:
    """Latch an operator stop and account for cooperating local invocations.

    An invocation is marked active before checking the underlying admission
    gates. A callback becomes locally admitted while holding the same lock that
    latches stop. A stop racing after that point reports STOP_REQUESTED until
    the callback returns; it never claims to preempt an in-flight callback.
    """

    def __init__(self) -> None:
        self._condition = Condition()
        self._stop_requested = False
        self._active_invocations = 0
        self._spent_invocations: set[str] = set()

    def request_stop(self) -> StopObservation:
        """Permanently refuse new admissions in this session."""
        with self._condition:
            self._stop_requested = True
            state = "QUIESCENT" if self._active_invocations == 0 else "STOP_REQUESTED"
            self._condition.notify_all()
            return StopObservation(state, self._active_invocations)

    def wait_for_quiescence(self, timeout_seconds: float) -> bool:
        """Observe local quiescence by a monotonic deadline; seconds are real time.

        False covers both a missing stop request and an in-flight or timed-out
        invocation. It must not be interpreted as physical shutdown evidence.
        """
        if type(timeout_seconds) not in (float, int) or not 0 <= timeout_seconds <= 3600:
            raise ValueError("timeout_seconds must be a finite value in [0, 3600]")
        deadline = monotonic() + timeout_seconds
        with self._condition:
            while not (self._stop_requested and self._active_invocations == 0):
                remaining = deadline - monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(remaining)
            return True

    def invoke(self, admission_inputs: dict[str, Any],
               effect: Callable[[dict[str, Any]], Any]) -> ControlledInvocation:
        """Check one emission and call an effect only after current admission.

        The host owns the effect and must route every relevant operation through
        this session. The callback receives the admitted certificate, not the
        private authority receipt. An exception propagates after local activity
        accounting is released; no external effect is inferred from its return.
        """
        if type(admission_inputs) is not dict or not callable(effect):
            raise TypeError("invoke requires plain admission inputs and a callable effect")
        with self._condition:
            if self._stop_requested:
                return ControlledInvocation("STOP_REQUESTED", "UNKNOWN", False)
            self._active_invocations += 1
        try:
            gate = evaluate_controlled_emission(**admission_inputs)
            if type(gate) is not dict:
                return ControlledInvocation("GATE_RESULT_INVALID", "UNKNOWN", False)
            admission = gate.get("admission")
            receipt = gate.get("receipt")
            if admission not in ("PASS", "REJECTED", "UNKNOWN"):
                return ControlledInvocation("GATE_RESULT_INVALID", "UNKNOWN", False)
            with self._condition:
                if self._stop_requested:
                    return ControlledInvocation("STOP_REQUESTED", admission, False, receipt)
                certificate = gate.get("emitted_certificate")
                if admission != "PASS":
                    return ControlledInvocation("ADMISSION_REFUSED", admission, False, receipt)
                if type(certificate) is not dict:
                    return ControlledInvocation("GATE_RESULT_INVALID", "UNKNOWN", False, receipt)
                action = receipt.get("action") if type(receipt) is dict else None
                invocation_id = action.get("invocation_id") if type(action) is dict else None
                if type(invocation_id) is not str or not 0 < len(invocation_id) <= 512:
                    return ControlledInvocation("GATE_RESULT_INVALID", "UNKNOWN", False, receipt)
                if invocation_id in self._spent_invocations:
                    return ControlledInvocation("LOCAL_REPLAY_REFUSED", "REJECTED", False, receipt)
                if len(self._spent_invocations) >= _MAX_SPENT_INVOCATIONS:
                    return ControlledInvocation("LOCAL_CAPACITY_EXHAUSTED", "UNKNOWN", False, receipt)
                self._spent_invocations.add(invocation_id)
                # This lock orders local callback admission before any stop latch.
                # The callback itself runs outside the lock and may remain active.
            value = effect(certificate)
            return ControlledInvocation("CALLBACK_RETURNED", "PASS", True, receipt, value)
        finally:
            with self._condition:
                self._active_invocations -= 1
                self._condition.notify_all()
