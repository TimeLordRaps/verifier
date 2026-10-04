"""Owned Windows process termination is observed through retained handles.

Verifier Standard (VSTD); application programming interface (API); operating
system (OS); identifier (ID). Time bounds use seconds; process counts are
dimensionless. All actual processes below are test-authored and job-owned.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes as w
import os
import sys
from types import SimpleNamespace

import pytest

from verifier.domains import verifier_execution as execution


class Accounting(ctypes.Structure):
    _fields_ = [("total", w.DWORD), ("active", w.DWORD)]


class Kernel:
    """Independent process-signal oracle despite an empty accounting snapshot."""

    def __init__(self, *, total: int = 2, completes: bool = True) -> None:
        self.total = total
        self.completes = completes
        self.terminated = False
        self.waits: dict[int, int] = {}
        self.signaled: set[int] = set()

    def TerminateJobObject(self, handle: int, exit_code: int) -> int:
        assert handle == 1 and exit_code == 1
        self.terminated = True
        return 1

    def QueryInformationJobObject(self, handle: int, kind: int,
                                  pointer: object, size: int, returned: object) -> int:
        assert handle == 1 and kind == 1
        pointer._obj.total = self.total
        pointer._obj.active = 0
        return 1

    def WaitForSingleObject(self, handle: int, milliseconds: int) -> int:
        assert handle in {101, 102} and milliseconds >= 0
        self.waits[handle] = self.waits.get(handle, 0) + 1
        if self.completes and self.waits[handle] >= 2:
            self.signaled.add(handle)
        return 0 if handle in self.signaled else 258


def selected_job(kernel: Kernel, monkeypatch: pytest.MonkeyPatch) -> object:
    job = execution._WindowsJob.__new__(execution._WindowsJob)
    job.ctypes = ctypes
    job.accounting_type = Accounting
    job.kernel = kernel
    job.handle = 1
    job._process_handles = {11: 101, 12: 102}
    # This unit fixture has an independently complete retained membership set.
    job._observe_processes = lambda: None
    ticks = iter(range(100))
    monkeypatch.setattr(execution, "time", SimpleNamespace(
        monotonic=lambda: float(next(ticks)), sleep=lambda seconds: None))
    return job


def test_zero_active_count_waits_for_retained_process_signals(monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = Kernel()
    job = selected_job(kernel, monkeypatch)
    job.stop()
    assert kernel.terminated
    assert kernel.signaled == {101, 102}, "accounting zero was mistaken for process exit"


def test_unsignaled_owned_process_cannot_be_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = Kernel(completes=False)
    job = selected_job(kernel, monkeypatch)
    with pytest.raises(OSError, match="termination"):
        job.stop()
    assert kernel.terminated and not kernel.signaled


def test_unobserved_lifetime_member_prevents_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = Kernel(total=3)
    job = selected_job(kernel, monkeypatch)
    with pytest.raises(OSError, match="termination|unobserved"):
        job.stop()
    assert kernel.terminated


def test_membership_observation_failure_still_attempts_owned_termination(monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = Kernel()
    job = selected_job(kernel, monkeypatch)
    def unavailable() -> None:
        raise OSError("selected process membership observation unavailable")
    job._observe_processes = unavailable
    with pytest.raises(OSError, match="membership"):
        job.stop()
    assert kernel.terminated


@pytest.mark.parametrize("failure", ["open", "query", "outside"])
def test_unestablished_member_never_enters_retained_inventory(failure: str) -> None:
    job = execution._WindowsJob.__new__(execution._WindowsJob)
    job.ctypes, job.handle, job._process_handles = ctypes, 1, {}
    closed: list[int] = []
    def member(handle: int, owner: int, result: object) -> int:
        assert handle == 909 and owner == 1
        result._obj.value = failure != "outside"
        return 0 if failure == "query" else 1
    job.kernel = SimpleNamespace(
        OpenProcess=lambda access, inherit, pid: 0 if failure == "open" else 909,
        IsProcessInJob=member, CloseHandle=closed.append)
    with pytest.raises(OSError):
        job._retain_process(7)
    assert job._process_handles == {}
    assert closed == ([] if failure == "open" else [909])


def test_retention_bound_prevents_opening_another_handle() -> None:
    job = execution._WindowsJob.__new__(execution._WindowsJob)
    job._process_handles = {pid: pid + 1000 for pid in range(1, 129)}
    def forbidden(*args: object) -> int:
        pytest.fail("handle opened beyond independently selected 128-member bound")
    job.kernel = SimpleNamespace(OpenProcess=forbidden)
    with pytest.raises(OSError, match="bound"):
        job._retain_process(129)
    assert len(job._process_handles) == 128


def test_incomplete_process_list_never_becomes_a_membership_observation() -> None:
    class ProcessList(ctypes.Structure):
        _fields_ = [("assigned", w.DWORD), ("included", w.DWORD),
                    ("ids", ctypes.c_size_t * 128)]
    job = execution._WindowsJob.__new__(execution._WindowsJob)
    job.ctypes, job.handle, job.process_ids_type = ctypes, 1, ProcessList
    def partial(handle: int, kind: int, result: object, size: int, returned: object) -> int:
        result._obj.assigned, result._obj.included = 129, 128
        return 1
    def forbidden(pid: int) -> None:
        pytest.fail("partial process membership was admitted")
    job.kernel = SimpleNamespace(QueryInformationJobObject=partial)
    job._retain_process = forbidden
    with pytest.raises(OSError, match="incomplete"):
        job._observe_processes()


def test_failed_process_signal_query_cannot_confirm_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = Kernel()
    kernel.WaitForSingleObject = lambda handle, timeout: 0xFFFFFFFF
    job = selected_job(kernel, monkeypatch)
    with pytest.raises(OSError, match="signal"):
        job.stop()
    assert kernel.terminated


@pytest.mark.skipif(os.name != "nt", reason="OS_CAPABILITY_GUARD: retained Windows process handles require Windows")
def test_real_descendant_handles_are_signaled_before_stop_returns(monkeypatch: pytest.MonkeyPatch) -> None:
    import _winapi

    class ProcessList(ctypes.Structure):
        _fields_ = [("assigned", w.DWORD), ("included", w.DWORD),
                    ("ids", ctypes.c_size_t * 16)]

    stop = execution._WindowsJob.stop
    observations: list[tuple[int, int]] = []
    def retained_stop(job: object) -> None:
        snapshot = ProcessList()
        assert job.kernel.QueryInformationJobObject(
            job.handle, 3, ctypes.byref(snapshot), ctypes.sizeof(snapshot), None)
        assert snapshot.assigned == snapshot.included <= 16
        member = job.kernel.IsProcessInJob
        member.argtypes = [w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL)]
        member.restype = w.BOOL
        handles: list[tuple[int, int]] = []
        try:
            for pid in list(snapshot.ids)[:snapshot.included]:
                handle = _winapi.OpenProcess(0x00101000, False, pid)
                handles.append((pid, handle))
                included = w.BOOL()
                assert member(handle, job.handle, ctypes.byref(included)) and included.value
            stop(job)
            observations.extend((pid, _winapi.WaitForSingleObject(handle, 0))
                                for pid, handle in handles)
        finally:
            # Even a counterexample must confirm its owned fixture's cleanup.
            for _, handle in handles:
                try:
                    assert _winapi.WaitForSingleObject(handle, 5000) == 0
                finally:
                    _winapi.CloseHandle(handle)

    monkeypatch.setattr(execution._WindowsJob, "stop", retained_stop)
    program = ("import subprocess,sys,time; "
        "p=subprocess.Popen([sys.executable,'-I','-S','-c','import time;time.sleep(30)']); "
        "print(p.pid,flush=True); time.sleep(30)")
    result = execution._run_windows([sys.executable, "-I", "-S", "-B", "-u", "-c", program],
                                    b"", 128 * 1024 * 1024, 1.0)
    child = int(result["stdout"].strip())
    assert result["timed_out"] is True and result["owned_job_empty"] is True
    assert child in {pid for pid, _ in observations}
    assert observations and all(signal == 0 for _, signal in observations)
