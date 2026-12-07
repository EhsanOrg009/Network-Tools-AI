"""The standalone endpoint script keeps process output and lifetime bounded."""

import os
import time

import pytest

import endpoint_agent


def run(code, **limits):
    return endpoint_agent.run_admin_script({"code": code}, 5, **limits)


def test_normal_script_and_exact_limits():
    result = run("import sys; print('123'); print('abc', file=sys.stderr)",
                 stdout_limit=5, stderr_limit=5, total_limit=10)
    assert result["ok"]
    assert result["stdout"].splitlines() == ["123"]
    assert result["stderr"].splitlines() == ["abc"]
    assert not result["stdout_truncated"] and not result["stderr_truncated"]


@pytest.mark.parametrize(("fd", "stream"), [(1, "stdout"), (2, "stderr")])
def test_large_stream_is_cut_off_during_execution(fd, stream):
    result = run(f"import os\nwhile True: os.write({fd}, b'x' * 8192)",
                 stdout_limit=1024, stderr_limit=1024, total_limit=2048)
    assert not result["ok"] and result["output_limit_exceeded"]
    assert result[f"{stream}_truncated"]
    assert len(result[stream]) == 1024
    assert result["duration_ms"] < 4000


def test_both_pipes_share_the_same_budget():
    result = run(
        "import os, threading\n"
        "t = threading.Thread(target=os.write, args=(1, b'x' * 3500))\n"
        "t.start(); os.write(2, b'y' * 3500); t.join()\n",
        stdout_limit=4096, stderr_limit=4096, total_limit=5000)
    assert result["output_limit_exceeded"]
    assert result["stdout"] and result["stderr"]
    assert len(result["stdout"]) + len(result["stderr"]) == 5000


def test_timeout_keeps_bounded_prefix_and_reaps():
    result = run("import time; print('started', flush=True); time.sleep(60)")
    assert not result["ok"] and result["timed_out"]
    assert result["error"] == "execution timeout"
    assert result["stdout"].strip() == "started"
    assert 4500 <= result["duration_ms"] < 8000


def process_alive(pid):
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes as win

        winfunc = endpoint_agent._windows_function
        open_process = winfunc("kernel32", "OpenProcess", [win.DWORD, win.BOOL, win.DWORD], win.HANDLE)
        wait = winfunc("kernel32", "WaitForSingleObject", [win.HANDLE, win.DWORD], win.DWORD)
        close = winfunc("kernel32", "CloseHandle", [win.HANDLE], win.BOOL)
        handle = open_process(0x00100000, False, pid)
        if not handle:
            return False
        try:
            return wait(handle, 0) == 258
        finally:
            close(handle)
    try:
        with open(f"/proc/{pid}/stat") as proc:
            return proc.read().rsplit(")", 1)[1].split()[0] not in {"Z", "X"}
    except FileNotFoundError:
        return False


@pytest.mark.parametrize("failure", [
    "while True: os.write(1, b'x' * 8192)",
    "raise RuntimeError('deliberate error')",
])
def test_child_is_reaped_when_the_script_fails(failure):
    script = (
        "import os, subprocess, sys\n"
        "p = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'])\n"
        "print(p.pid, flush=True)\n" + failure
    )
    result = run(script, stdout_limit=1024)
    assert not result["ok"]
    pid = int(result["stdout"].splitlines()[0])
    deadline = time.monotonic() + 2
    while process_alive(pid) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not process_alive(pid)
    assert run("print('next')")["ok"]


def test_spawn_failure_is_reported(monkeypatch):
    def fail(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(endpoint_agent.subprocess, "Popen", fail)
    assert run("print('never')") == {"ok": False, "error": "script process failed: FileNotFoundError"}
