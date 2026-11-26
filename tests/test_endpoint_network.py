"""Passive interface snapshots and delta semantics with synthetic fixtures."""

import json
from pathlib import Path

import pytest

import endpoint_agent as ep


NETDEV = """Inter-| Receive | Transmit
 face | bytes packets errs drop fifo frame compressed multicast | bytes packets errs drop fifo colls carrier compressed
  lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
eth0: 2000 20 2 3 0 0 0 0 3000 30 4 5 0 0 0 0
veth1: 4000 40 0 1 0 0 0 0 5000 50 0 2 0 0 0 0
"""


def test_netdev_all_directions_loopback_and_virtual_interfaces():
    interfaces = ep.parse_proc_net_dev(NETDEV)
    assert [r["interface"] for r in interfaces] == ["lo", "eth0", "veth1"]
    eth = interfaces[1]
    assert (eth["rx_bytes"], eth["tx_bytes"], eth["rx_packets"], eth["tx_packets"]) == (2000, 3000, 20, 30)
    assert (eth["rx_errors"], eth["tx_errors"], eth["rx_dropped"], eth["tx_dropped"]) == (2, 4, 3, 5)
    assert eth["errors"] == 6 and eth["drops"] == 8


def test_netdev_missing_invalid_counters_are_not_zero():
    row = ep.parse_proc_net_dev("eth0: 100 X 2 3 0 0 0 0 200 5 -1 6 0 0 0 0")[0]
    assert "rx_packets" not in row and "tx_errors" not in row and "errors" not in row
    assert row["tx_packets"] == 5 and row["rx_bytes"] == 100
    assert ep.parse_proc_net_dev("../eth: 1 2 3 4 5 6 7 8 9") == []
    assert ep.parse_proc_net_dev("bad-data") == []


def sys_interface(root, name="eth0", *, index=2, speed="1000", mac="00:11:22:33:44:55", assign="0"):
    base = root/name
    base.mkdir()
    for key, value in {"ifindex": str(index), "speed": speed, "operstate": "up", "flags": "0x1003",
                       "address": mac, "addr_assign_type": assign}.items():
        (base/key).write_text(value)
    (base/"statistics").mkdir()
    for key, value in {"rx_bytes": 1000, "tx_bytes": 2000, "rx_packets": 10, "tx_packets": 20,
                       "rx_errors": 1, "tx_errors": 2, "rx_dropped": 3, "tx_dropped": 4}.items():
        (base/"statistics"/key).write_text(str(value))
    return base


def test_sysfs_statistics_speed_state_and_missing_interface(tmp_path):
    sys_interface(tmp_path)
    row = ep._read_linux_sysfs_net("eth0", tmp_path)
    assert row["link_speed_bps"] == 1_000_000_000
    assert row["oper_state"] == "up" and row["admin_state"] == "up" and row["ifindex"] == 2
    assert row["rx_dropped"] == 3 and row["permanent_mac"] == "00:11:22:33:44:55"
    assert ep._read_linux_sysfs_net("missing", tmp_path) == {}
    assert ep._read_linux_sysfs_net("../escape", tmp_path) == {}


@pytest.mark.parametrize("speed", ["-1", "0", "unknown", ""])
def test_unknown_speed_never_assumes_capacity(tmp_path, speed):
    sys_interface(tmp_path, speed=speed)
    assert "link_speed_bps" not in ep._read_linux_sysfs_net("eth0", tmp_path)


def test_linux_snapshot_fallback_reuses_sysfs_and_does_not_reread_available_stats(tmp_path, monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", False)
    sys_interface(tmp_path)
    original = ep._read_native_file
    reads = []

    def read(path, *args):
        reads.append(str(path))
        if str(path) == "/proc/net/dev":
            return NETDEV.splitlines()[0] + "\n" + NETDEV.splitlines()[1] + "\n" + NETDEV.splitlines()[3]
        return original(path, *args)

    monkeypatch.setattr(ep, "_read_native_file", read)
    rows, _ = ep._collect_network_interfaces_snapshot(sys_net_root=tmp_path)
    assert rows[0]["rx_bytes"] == 2000
    assert not any("statistics/rx_bytes" in p for p in reads)
    reads.clear()

    def fallback(path, *args):
        if str(path) == "/proc/net/dev":
            raise PermissionError()
        return original(path, *args)
    monkeypatch.setattr(ep, "_read_native_file", fallback)
    rows, errors = ep._collect_network_interfaces_snapshot(sys_net_root=tmp_path)
    assert rows[0]["rx_bytes"] == 1000 and errors


def test_interface_identity_survives_rename_randomized_mac_and_detects_replacement():
    first = {"interface": "eth0", "ifindex": 2, "permanent_mac": "00:11:22:33:44:55"}
    renamed = {**first, "interface": "uplink"}
    assert ep._interface_resource_id(first) == ep._interface_resource_id(renamed)
    assert ep._interface_resource_id(first) != ep._interface_resource_id({**first, "ifindex": 3})
    assert ep._interface_resource_id(first) != ep._interface_resource_id({**first, "permanent_mac": "00:11:22:33:44:66"})
    random = {"interface": "wifi0", "ifindex": 4, "mac": "02:11:22:33:44:55"}
    assert ep._interface_resource_id(random) == ep._interface_resource_id({**random, "mac": "02:22:33:44:55:66"})


def test_network_rates_monotonic_first_reset_missing_and_clock_order():
    tracker = ep.InterfaceRateTracker()
    assert tracker.compute("eth0", 1_000_000, 2_000_000, ifindex=2, now_mono=10) == {}
    assert tracker.compute("eth0", 100, 100, ifindex=2, now_mono=10) == {}
    assert tracker.compute("eth0", 100, 100, ifindex=2, now_mono=9) == {}
    rates = tracker.compute("renamed", 1_500_000, 2_250_000, ifindex=2, link_speed_bps=1_000_000, now_mono=20)
    assert rates == {"rx_rate_bps": 400000, "tx_rate_bps": 200000, "bandwidth_utilization_percent": 40}
    assert tracker.compute("renamed", 10, 10, ifindex=2, now_mono=30) == {}
    assert tracker.compute("renamed", None, 20, ifindex=2, now_mono=40) == {}
    assert tracker.compute("renamed", 30, 30, ifindex=2, now_mono=50) == {}
    assert tracker.compute("replaced", 40, 40, ifindex=3, now_mono=60) == {}


def test_no_bandwidth_utilization_without_speed():
    tracker = ep.InterfaceRateTracker()
    tracker.compute("lo", 1, 1, now_mono=0)
    assert tracker.compute("lo", 2, 3, now_mono=1) == {"rx_rate_bps": 8, "tx_rate_bps": 16}


def test_windows_network_optional_properties_remain_unavailable(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    guid = "01234567-89ab-cdef-0123-456789abcdef"
    rows = [{"i": "Ethernet", "idx": 2, "guid": guid, "r": 100, "t": 200, "rp": 10, "tp": 20,
             "re": 1, "te": 2, "rd": 3, "td": 4, "spd": 1_000_000_000, "st": "1", "adm": "1"},
            {"i": "VPN", "idx": 3, "r": 500, "t": 600, "rp": None, "tp": None, "re": None,
             "te": None, "rd": None, "td": None, "spd": None, "st": "Unknown", "adm": "Unknown"}]

    def command(argv, **kwargs):
        assert "ReceiveLinkSpeed" in argv[-1] and "PacketSum" in argv[-1]
        assert "ReceivedMulticastPackets" in argv[-1] and "SentBroadcastPackets" in argv[-1]
        assert "NonUnicastPackets" not in argv[-1]
        assert "[uint64]$_.ReceivedBytes" not in argv[-1]
        return 0, json.dumps(rows), ""

    monkeypatch.setattr(ep, "_run_telemetry_cmd", command)
    interfaces, errors = ep._collect_network_interfaces_snapshot()
    assert not errors and interfaces[0]["resource_id"] == "if:" + guid
    assert interfaces[0]["rx_packets"] == 10 and interfaces[0]["tx_errors"] == 2
    assert interfaces[0]["link_speed_bps"] == 1_000_000_000 and interfaces[0]["admin_state"] == "up"
    assert "rx_packets" not in interfaces[1] and "rx_errors" not in interfaces[1] and "link_speed_bps" not in interfaces[1]
    assert interfaces[1]["oper_state"] == "unknown"


def test_windows_network_parse_failure_and_permission(monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *args, **kwargs: (1, "", "access denied"))
    assert ep._collect_network_interfaces_snapshot() == ([], ["access denied"])
    monkeypatch.setattr(ep, "_run_telemetry_cmd", lambda *args, **kwargs: (0, "{invalid", ""))
    assert ep._collect_network_interfaces_snapshot()[0] == []
