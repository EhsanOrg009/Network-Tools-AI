"""Synthetic OS snapshots and mocked native Windows ABIs; no hardware probes."""

import ctypes
import json
from types import SimpleNamespace

import pytest

import endpoint_agent as ep


def test_proc_stat_accounts_guest_once_and_keeps_idle_separate():
    counters = ep.parse_proc_stat("cpu 100 10 30 200 20 2 3 5 40 4\ncpu0 50 5 15 100 10 1 2 3\nctxt 99\ncpuX 1 2 3 4")
    assert counters["total"][:3] == (370, 200, 20)
    assert counters["cpu0"].total == 186
    assert set(counters) == {"total", "cpu0"}
    tracker = ep.CpuDeltaTracker()
    assert tracker.compute(counters, 10) == {}
    measured = tracker.compute(ep.parse_proc_stat("cpu 160 10 40 220 30 2 3 5 80 4\ncpu0 80 5 20 110 15 1 2 3"), 20)
    assert measured["total"] == {"utilization_percent": 70, "idle_percent": 20, "iowait_percent": 10}
    assert measured["cpu0"]["utilization_percent"] == 70


@pytest.mark.parametrize("text", ["", "cpu", "cpu 1 2 3", "cpu 1 -1 2 3", "cpu 1 X 2 3", "cpu NaN 2 3 4"])
def test_proc_stat_ignores_invalid_lines(text):
    assert ep.parse_proc_stat(text) == {}


def test_cpu_clock_order_zero_delta_and_reset_do_not_fabricate_values():
    tracker = ep.CpuDeltaTracker()
    assert tracker.compute({"total": (1000, 500, 100)}, 10) == {}
    assert tracker.compute({"total": (2000, 600, 100)}, 10) == {}
    assert tracker.compute({"total": (50, 20, 0)}, 9) == {}
    assert tracker.compute({"total": (1100, 520, 110)}, 20)["total"]["utilization_percent"] == 70
    assert tracker.compute({"total": (1100, 520, 110)}, 30) == {}
    assert tracker.compute({"total": (10, 5, 0)}, 40) == {}
    assert tracker.compute({"total": (20, 8, 1)}, 50)["total"]["utilization_percent"] == 60


def test_cpu_component_reset_is_detected_even_if_total_increases():
    tracker = ep.CpuDeltaTracker()
    tracker.compute(ep.parse_proc_stat("cpu 100 0 50 100 0 0 0 0"), 1)
    assert tracker.compute(ep.parse_proc_stat("cpu 10 0 250 200 0 0 0 0"), 2) == {}


def test_old_proc_stat_does_not_claim_an_unexposed_iowait_field():
    snapshot = ep.parse_proc_stat("cpu 10 0 20 70\ncpu0 10 0 20 70")
    assert snapshot["total"].iowait_supported is False


def test_cpu_large_counters_missing_core_and_invalid_time():
    tracker = ep.CpuDeltaTracker()
    large = 2**60
    tracker.compute({"total": (large, large//2, 0), "cpu0": (100, 50, 0)}, 1)
    assert tracker.compute({"total": (large+100, large//2+50, 0)}, 2)["total"]["utilization_percent"] == 50
    assert tracker.compute({"total": (large+200, large//2+100, 0)}, float("nan")) == {}
    assert tracker.compute({"total": (large+200, large//2+100, 0), "cpu0": (200, 100, 0)}, 3).keys() == {"total"}


@pytest.mark.parametrize("text", ["1 2", "-1 2 3", "nan 2 3", "inf 2 3", "1 two 3"])
def test_loadavg_invalid(text):
    assert ep.parse_proc_loadavg(text) is None


def test_loadavg_keeps_three_windows_separate():
    assert ep.parse_proc_loadavg("0.12 0.34 0.56 1/100 42") == (0.12, 0.34, 0.56)


def test_windows_native_cpu_uses_kernel_including_idle(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    monkeypatch.setattr(ep, "_read_windows_per_core_counters", lambda: {})
    monkeypatch.setattr(ep.os, "cpu_count", lambda: 2)
    times = iter([(100, 180, 20), (120, 250, 50)])

    def system_times(idle, kernel, user):
        for pointer, value in zip((idle, kernel, user), next(times)):
            pointer._obj.dwLowDateTime = value
            pointer._obj.dwHighDateTime = 0
        return 1

    monkeypatch.setattr(ep, "_windows_function", lambda *args: system_times)
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *args, **kwargs: (0, "3", ""))
    tracker = ep.CpuDeltaTracker()
    first, cores, queue, status = ep._read_windows_cpu_counters()
    assert first["total"].total == 200 and cores == 2 and queue == 3 and status == "available"
    assert tracker.compute(first, 1) == {}
    second, *_ = ep._read_windows_cpu_counters()
    assert tracker.compute(second, 11)["total"] == {"utilization_percent": 80, "idle_percent": 20, "iowait_percent": 0}


def test_windows_per_core_native_buffer_length_and_values(monkeypatch):
    def native(library, name, argtypes, restype):
        if name == "GetActiveProcessorCount":
            return lambda group: 2
        assert name == "NtQuerySystemInformation" and restype is ctypes.c_int32

        def query(information_class, buffer, length, returned):
            assert information_class == 8
            for entry in buffer._obj:
                entry.idle, entry.kernel, entry.user = 100, 150, 50
            returned._obj.value = length
            return 0
        return query

    monkeypatch.setattr(ep, "_windows_function", native)
    assert ep._read_windows_per_core_counters() == {
        "cpu0": ep.CpuCounters(200, 100, 0, (150, 50, 100)),
        "cpu1": ep.CpuCounters(200, 100, 0, (150, 50, 100)),
    }
    monkeypatch.setattr(ep, "_windows_function", lambda *args: lambda *call: 128)
    assert ep._read_windows_per_core_counters() == {}


def test_windows_native_cpu_failure_is_unavailable(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    monkeypatch.setattr(ep, "_read_windows_per_core_counters", lambda: {})
    monkeypatch.setattr(ep, "_windows_function", lambda *args: lambda *call: 0)
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *args, **kwargs: (127, "", "unavailable"))
    assert ep._read_windows_cpu_counters()[0] == {}
    assert ep._read_windows_cpu_counters()[3] == "unavailable"


def test_memory_available_is_not_memfree_and_swap_uses_bytes():
    parsed = ep.parse_proc_meminfo("MemTotal: 1000 kB\nMemAvailable: 400 kB\nMemFree: 10 kB\nSwapTotal: 500 kB\nSwapFree: 200 kB")
    memory, swap, status = ep._memory_and_swap_from_meminfo(parsed)
    assert memory["available_bytes"] == 409600
    assert memory["used_bytes"] == 614400 and memory["used_percent"] == 60
    assert swap == {"total_bytes": 512000, "used_bytes": 307200, "free_bytes": 204800, "used_percent": 60}
    assert status == "available"


def test_no_swap_is_not_failure_and_no_percentage_is_invented():
    memory, swap, status = ep._memory_and_swap_from_meminfo({"MemTotal": 1000, "MemAvailable": 400, "SwapTotal": 0})
    assert status == "not_configured" and swap["total_bytes"] == 0 and swap["used_percent"] is None
    assert ep._memory_and_swap_from_meminfo({"MemTotal": 1000})[2] == "unavailable"


def test_memory_missing_available_only_emits_known_total():
    memory, *_ = ep._memory_and_swap_from_meminfo({"MemTotal": 1000, "MemFree": 10})
    assert memory["total_bytes"] == 1024000
    assert memory["available_bytes"] is None and memory["used_percent"] is None
    estimated, *_ = ep._memory_and_swap_from_meminfo({"MemTotal": 1000, "MemFree": 100, "Buffers": 20, "Cached": 180})
    assert estimated["available_bytes"] == 307200 and estimated["available_estimated"] is True


@pytest.mark.parametrize("text", ["MemTotal: -10 kB", "MemTotal: 1 MB", "MemTotal: invalid kB", "MemTotal: 123", "MemTotal: 0 kB"])
def test_memory_units_invalid_values_and_zero_capacity(text):
    assert ep._memory_and_swap_from_meminfo(ep.parse_proc_meminfo(text))[0] is None


def test_memory_invalid_free_and_large_integer_are_preserved_honestly():
    memory, swap, status = ep._memory_and_swap_from_meminfo({"MemTotal": 2**50, "MemAvailable": 2**49,
                                                          "SwapTotal": 100, "SwapFree": 101})
    assert memory["used_bytes"] == 2**59 and memory["used_percent"] == 50
    assert swap is None and status == "error"
    assert ep._memory_and_swap_from_meminfo({"MemTotal": 100, "MemAvailable": 101})[0]["available_bytes"] is None


def test_windows_memory_abi_uses_32_bit_dwords(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    function = SimpleNamespace()

    def read(pointer):
        structure = pointer._obj
        assert structure.dwLength == 64
        structure.ullTotalPhys, structure.ullAvailPhys = 8*1024**3, 3*1024**3
        return 1

    monkeypatch.setattr(ep, "_windows_function", lambda *args: read)
    assert ep._read_windows_memory_ctypes() == (8*1024**3, 3*1024**3)


@pytest.mark.parametrize("payload,status,total,used", [
    ('[{"t":100,"u":25},{"t":200,"u":50}]', "available", 300, 75),
    ("[]", "not_configured", 0, 0), ("null", "not_configured", 0, 0),
    ('[{"t":null,"u":0}]', "error", None, None),
    ('[{"t":-1,"u":0}]', "error", None, None),
    ('[{"t":100,"u":101}]', "error", None, None),
])
def test_windows_pagefile_provider_semantics(monkeypatch, payload, status, total, used):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    monkeypatch.setattr(ep, "_read_windows_memory_ctypes", lambda: (10000, 4000))
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *args, **kwargs: (0, payload, ""))
    memory, swap, observed = ep._read_memory_and_swap_snapshot(include_swap=True)
    assert memory["used_percent"] == 60 and observed == status
    if total is None:
        assert swap is None
    else:
        assert swap["total_bytes"] == total*1024**2 and swap["used_bytes"] == used*1024**2


def test_windows_pagefile_denied_is_distinct_from_no_pagefile(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    monkeypatch.setattr(ep, "_read_windows_memory_ctypes", lambda: (10000, 4000))
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *args, **kwargs: (1, "", "access denied"))
    assert ep._read_memory_and_swap_snapshot(include_swap=True)[1:] == (None, "permission_denied")


@pytest.mark.parametrize("value", [None, True, -1, 2**64, 1.5, "nan", "-1"])
def test_native_counters_reject_unknown_and_invalid_without_zero(value):
    with pytest.raises(ValueError):
        ep._native_counter(value)
