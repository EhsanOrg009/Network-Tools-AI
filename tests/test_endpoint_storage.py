"""Filesystem and raw I/O fixtures, including Windows API behavior."""

import ctypes
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import endpoint_agent as ep


MOUNTS = """24 1 8:1 / / rw - ext4 /dev/sda1 rw
25 1 8:2 / /home rw - ext4 /dev/sda2 rw
26 1 0:1 / /proc rw - proc proc rw
27 1 0:2 / /run rw - tmpfs tmpfs rw
28 1 0:3 / /remote rw - nfs server:/data rw
29 1 8:3 / /media/My\\040Disk rw - ext4 /dev/sda3 ro
"""


def stat(**changes):
    return SimpleNamespace(f_blocks=1000, f_frsize=4096, f_bfree=400, f_bavail=300,
                           f_flag=0, f_fsid=123, **changes)


def test_mount_parsers_unescape_and_filter_policy(monkeypatch):
    assert ep.parse_proc_mounts(MOUNTS)[-1][1] == "/media/My Disk"
    assert ep.parse_proc_mounts(mounts_text="/dev/sda1 / ext4 rw 0 0") == [("/dev/sda1", "/", "ext4")]
    assert ep.is_excluded_filesystem("/proc/sys", "ext4")
    assert not ep.is_excluded_filesystem("/process-data", "ext4")
    assert ep.is_excluded_filesystem("/tmp", "tmpfs")
    monkeypatch.setenv("ENDPOINT_FS_EXCLUDE_TYPES", "ext4")
    types, prefixes = ep._configured_fs_exclusions()
    assert "ext4" in types and "nfs" in types
    monkeypatch.setenv("ENDPOINT_FS_INCLUDE_TYPES", "overlay")
    assert "overlay" not in ep._configured_fs_exclusions()[0]


def test_filesystem_capacity_distinguishes_reserved_from_available(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", False)
    monkeypatch.setattr(ep, "_read_native_file", lambda *args: MOUNTS)
    records, status, reason = ep.collect_filesystems(statvfs_fn=lambda path: stat())
    assert status == "available" and reason is None
    assert [r["mountpoint"] for r in records] == ["/", "/home", "/media/My Disk"]
    root = records[0]
    assert (root["total_bytes"], root["used_bytes"], root["available_bytes"], root["used_percent"]) == (
        4096000, 2457600, 1228800, 60)
    assert len({r["resource_id"] for r in records}) == 3
    changed, *_ = ep.collect_filesystems(statvfs_fn=lambda path: SimpleNamespace(
        f_blocks=1000, f_frsize=4096, f_bfree=400, f_bavail=300, f_fsid=456, f_flag=1))
    assert changed[0]["resource_id"] != root["resource_id"] and changed[0]["read_only"]


def test_filesystem_permission_and_disappearance_do_not_abort_others(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", False)
    monkeypatch.setattr(ep, "_read_native_file", lambda *args: MOUNTS)

    def query(path):
        if path == "/":
            raise PermissionError()
        if path == "/home":
            raise FileNotFoundError()
        return stat()

    records, status, _ = ep.collect_filesystems(statvfs_fn=query)
    assert [r["mountpoint"] for r in records] == ["/media/My Disk"] and status == "available"
    assert ep.collect_filesystems(statvfs_fn=lambda path: (_ for _ in ()).throw(PermissionError()))[1] == "permission_denied"


def test_zero_capacity_has_no_percentage_and_invalid_capacity_is_not_clamped(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", False)
    monkeypatch.setattr(ep, "_read_native_file", lambda *args: MOUNTS)
    zero = SimpleNamespace(f_blocks=0, f_frsize=4096, f_bfree=0, f_bavail=0)
    records, *_ = ep.collect_filesystems(statvfs_fn=lambda path: zero)
    assert records[0]["total_bytes"] == 0 and records[0]["used_percent"] is None
    invalid = SimpleNamespace(f_blocks=1000, f_frsize=4096, f_bfree=1001, f_bavail=400)
    assert ep.collect_filesystems(statvfs_fn=lambda path: invalid)[0] == []


def test_windows_volumes_use_native_guid_and_filter_remote_removable(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)

    def native(library, name, argtypes, restype):
        if name == "GetLogicalDriveStringsW":
            def drives(length, buffer):
                buffer.value = "C:\\"
                for index, ch in enumerate("C:\\\0D:\\\0R:\\\0N:\\\0"):
                    buffer[index] = ch
                return 16
            return drives
        if name == "GetDriveTypeW":
            return lambda root: {"C": 3, "D": 3, "R": 2, "N": 4}[root[0]]
        if name == "GetVolumeNameForVolumeMountPointW":
            def guid(root, buffer, size):
                buffer.value = "volume-" + root[0]
                return 1
            return guid
        assert name == "GetDiskFreeSpaceExW" and restype is ctypes.c_int32
        def capacity(root, available, total, free):
            if root.value.startswith("D"):
                return 0
            available._obj.value, total._obj.value, free._obj.value = 300, 1000, 400
            return 1
        return capacity

    monkeypatch.setattr(ep, "_windows_function", native)
    records, status, _ = ep._collect_filesystems_windows()
    assert status == "available" and [r["mountpoint"] for r in records] == ["C:"]
    assert records[0]["used_percent"] == 60 and records[0]["available_bytes"] == 300
    assert [r["mountpoint"] for r in ep._collect_filesystems_windows(include_removable=True, include_remote=True)[0]] == ["C:", "R:", "N:"]


DISKS = """8 0 sda 10 0 20 30 40 0 50 60 0 70 80
8 1 sda1 10 0 20 30 40 0 50 60 0 70 80
259 0 nvme0n1 11 0 21 31 41 0 51 61 0 71 81
259 1 nvme0n1p1 11 0 21 31 41 0 51 61 0 71 81
253 0 dm-0 11 0 21 31 41 0 51 61 0 71 81
9 0 md0 11 0 21 31 41 0 51 61 0 71 81
7 0 loop0 11 0 21 31 41 0 51 61 0 71 81
"""


def test_diskstats_sectors_are_512_bytes_and_no_partition_double_count():
    records = ep.parse_proc_diskstats(DISKS, sys_block_root=None)
    assert [r["disk"] for r in records] == ["sda", "nvme0n1"]
    assert records[0]["read_bytes"] == 10240 and records[0]["write_bytes"] == 25600
    assert records[0]["read_ops_total"] == 10 and records[0]["busy_time_ms_total"] == 70
    assert records[0]["read_time_ms_total"] == 30 and records[0]["write_time_ms_total"] == 60


def test_sys_block_discovery_and_invalid_diskstats(tmp_path):
    (tmp_path/"sda").mkdir()
    (tmp_path/"nvme0n1").mkdir()
    records = ep.parse_proc_diskstats(DISKS, sys_block_root=tmp_path)
    assert len(records) == 2
    assert ep.parse_proc_diskstats("8 0 sda -1 0 20 30 40 0 50 60 0 70 80", sys_block_root=None) == []
    assert ep.parse_proc_diskstats("8 0 sda 1 invalid", sys_block_root=None) == []


def test_windows_physical_disk_raw_counters_are_not_capacity(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    payload = [{"Name": "0 C:", "rb": 12000, "wb": 34000, "ro": 50, "wo": 60},
               {"Name": "1 D:", "rb": None, "wb": 200, "ro": None, "wo": 5},
               {"Name": "_Total", "rb": 999}]
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *args, **kwargs: (0, json.dumps(payload), ""))
    disks, status, _ = ep.collect_disk_io()
    assert status == "available" and len(disks) == 2
    assert disks[0]["read_bytes"] == 12000 and disks[0]["resource_id"] == "disk:windows:0"
    assert "read_bytes" not in disks[1] and "read_time_ms_total" not in disks[0]
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *args, **kwargs: (1, "", "access denied"))
    assert ep.collect_disk_io()[1] == "permission_denied"
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *args, **kwargs: (0, "[]", ""))
    assert ep.collect_disk_io()[1] == "unavailable"


def test_native_file_reads_are_bounded(tmp_path):
    source = tmp_path/"stat"
    source.write_text("12345")
    with pytest.raises(ValueError, match="collection limit"):
        ep._read_native_file(source, 4)
