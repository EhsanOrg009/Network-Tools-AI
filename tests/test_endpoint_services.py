"""Allowlisted service queries and bounded subprocess capture, without OS services."""

import ctypes
import io
import subprocess
from pathlib import Path

import pytest

import endpoint_agent as ep


@pytest.mark.parametrize("identifier", ["../ssh", "ssh;id", "$(whoami)", "-ssh", "a\nb", "x"*129])
def test_invalid_service_configuration_is_rejected(identifier):
    with pytest.raises(ValueError, match="identifier"):
        ep.parse_service_allowlist([identifier])


def test_service_allowlist_is_explicit_bounded_and_deduplicated():
    assert ep.parse_service_allowlist(None) == []
    assert ep.parse_service_allowlist("ssh,nginx,ssh,postgresql@15-main") == ["ssh", "nginx", "postgresql@15-main"]
    with pytest.raises(ValueError, match="too many"):
        ep.parse_service_allowlist([f"svc{i}" for i in range(33)])
    assert ep.collect_monitored_services([]) == ([], "not_configured", None)


def test_systemctl_maps_identifiers_and_aliases_instead_of_position():
    text = """Id=nginx.service
LoadState=loaded
ActiveState=activating
UnitFileState=enabled

Id=sshd.service
Names=sshd.service ssh.service
LoadState=loaded
ActiveState=active
UnitFileState=enabled

Id=stopped.service
LoadState=loaded
ActiveState=inactive
UnitFileState=disabled

Id=stopping.service
LoadState=loaded
ActiveState=deactivating
UnitFileState=static

Id=unknown.service
LoadState=loaded
ActiveState=mystery
"""
    rows = ep.parse_systemctl_show(text, ["ssh", "nginx", "stopped", "stopping", "unknown", "missing"])
    assert [r["state"] for r in rows] == ["RUNNING", "START_PENDING", "STOPPED", "STOP_PENDING", "UNKNOWN", "UNAVAILABLE"]
    assert rows[4]["state_numeric"] is None and rows[5]["collection_status"] == "unavailable"
    assert rows[3]["enabled_numeric"] is None and rows[2]["enabled"] == "disabled"


def test_systemd_unsupported_and_safe_one_command_for_allowlist(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", False)
    monkeypatch.setattr(ep.shutil, "which", lambda name: None)
    assert ep.collect_monitored_services(["ssh"])[1] == "unsupported"
    monkeypatch.setattr(ep.shutil, "which", lambda name: "/usr/bin/systemctl")
    monkeypatch.setattr(Path, "exists", lambda path: str(path) == "/run/systemd/system")
    calls = []

    def command(argv, **kwargs):
        calls.append(argv)
        assert argv[-3:] == ["--", "ssh", "nginx"] and kwargs["timeout"] == 8
        return 0, "Id=ssh.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled", ""
    monkeypatch.setattr(ep, "_run_telemetry_cmd", command)
    rows, status, _ = ep.collect_monitored_services(["ssh", "nginx"])
    assert status == "available" and len(calls) == 1 and rows[1]["state"] == "UNAVAILABLE"
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *a, **k: (1, "", "permission denied"))
    assert ep.collect_monitored_services(["ssh"])[1] == "permission_denied"


def test_windows_scm_rights_handles_states_and_missing_services(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    states = {"running": 4, "stopped": 1, "starting": 2, "stopping": 3, "paused": 7}
    handles = {name: (1 << 40) + index for index, name in enumerate(states, 1)}
    closed = []
    error = [0]

    def native(library, name, argtypes, restype):
        if name == "OpenSCManagerW":
            assert restype is ctypes.c_void_p
            return lambda machine, database, rights: (1 << 40) if rights == 1 and machine is None else 0
        if name == "OpenServiceW":
            assert restype is ctypes.c_void_p
            def open_service(manager, service, rights):
                assert manager == 1 << 40 and rights in (4, 5)
                if service == "denied":
                    error[0] = 5
                    return 0
                if service == "missing":
                    error[0] = 1060
                    return 0
                return handles[service]
            return open_service
        if name == "GetLastError":
            return lambda: error[0]
        if name == "CloseServiceHandle":
            return lambda handle: closed.append(handle) or 1
        if name == "QueryServiceStatusEx":
            def query(handle, level, pointer, length, needed):
                assert level == 0 and length == 36
                pointer._obj.state = states[next(name for name, h in handles.items() if h == handle)]
                return 1
            return query
        assert name == "QueryServiceConfigW"
        def config(handle, buffer, length, needed):
            assert length == 8192
            (ctypes.c_uint32 * 3).from_buffer(buffer._obj)[1] = 2
            return 1
        return config

    monkeypatch.setattr(ep, "_windows_function", native)
    rows, status, _ = ep.collect_monitored_services([*states, "Denied", "Missing"])
    assert status == "available"
    assert [r["state"] for r in rows] == ["RUNNING", "STOPPED", "START_PENDING", "STOP_PENDING", "UNKNOWN", "UNKNOWN", "UNAVAILABLE"]
    assert rows[5]["collection_status"] == "permission_denied" and rows[6]["collection_status"] == "unavailable"
    assert set(closed) == {1 << 40, *handles.values()}
    assert all(r["enabled"] == "enabled" for r in rows[:5])
    assert all("process_id" not in row for row in rows)


@pytest.mark.parametrize("code,state", [(1, "STOPPED"), (2, "START_PENDING"), (3, "STOP_PENDING"), (4, "RUNNING"), (7, "UNKNOWN")])
def test_legacy_windows_service_parsers_are_not_locale_control_commands(code, state):
    assert ep.parse_windows_sc_query(f"STATE : {code} ANY_STATE")[0] == state
    assert ep.parse_windows_sc_qc("START_TYPE : 3 DEMAND_START") == ("manual", 0)


def test_telemetry_subprocess_has_fixed_executable_and_bounded_capture(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    monkeypatch.setattr(ep, "_windows_system_directory", lambda: Path("C:/Windows/System32"))
    instances = []

    class Process:
        def __init__(self, argv, **kwargs):
            assert argv[0] == "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
            assert kwargs["shell"] is False and kwargs["stdin"] == subprocess.DEVNULL
            self.stdout, self.stderr = io.BytesIO(b"x"*5000), io.BytesIO(b"")
            self.returncode, self.killed = 0, False
            instances.append(self)
        def kill(self):
            self.killed = True
        def wait(self, timeout):
            return self.returncode

    monkeypatch.setattr(ep.subprocess, "Popen", Process)
    assert ep._run_telemetry_cmd(["powershell", "-NoProfile", "-Command", "fixed_script"], max_bytes=64) == (124, "", "output_limit")
    assert instances[0].killed


def test_telemetry_subprocess_timeout_terminates_observation(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", False)
    class Process:
        returncode = 0
        stdout, stderr = io.BytesIO(), io.BytesIO()
        killed = False
        def __init__(self, *args, **kwargs):
            pass
        def wait(self, timeout):
            if not self.killed:
                raise subprocess.TimeoutExpired("systemctl", timeout)
        def kill(self):
            self.killed = True
    monkeypatch.setattr(ep.subprocess, "Popen", Process)
    assert ep._run_telemetry_cmd(["systemctl", "show", "ssh"], timeout=0.1) == (124, "", "timeout")
