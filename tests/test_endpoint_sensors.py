"""Optional readable native sensors, entirely under temporary fixture paths."""

from pathlib import Path

import pytest

import endpoint_agent as ep


def test_same_named_sensors_have_distinct_resources_and_native_temperature_units(tmp_path, monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", False)
    thermal, hwmon = tmp_path/"thermal", tmp_path/"hwmon"
    thermal.mkdir()
    hwmon.mkdir()
    for index in range(2):
        zone = thermal/f"thermal_zone{index}"
        zone.mkdir()
        (zone/"type").write_text("cpu")
        (zone/"temp").write_text(str(40000+index*2500))
    for index in range(2):
        chip = hwmon/f"hwmon{index}"
        chip.mkdir()
        (chip/"name").write_text("coretemp")
        (chip/"temp1_label").write_text("Package")
        (chip/"temp1_input").write_text("45000")
    rows, status, _ = ep.read_linux_thermal_sensors(thermal_root=thermal, hwmon_root=hwmon)
    assert status == "available" and len(rows) == 4
    assert len({row["resource_id"] for row in rows}) == 4
    assert rows[0]["temperature_celsius"] == 40 and rows[1]["temperature_celsius"] == 42.5


def test_absent_and_invalid_sensors_are_unavailable_not_zero(tmp_path, monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", False)
    zone = tmp_path/"thermal_zone0"
    zone.mkdir()
    (zone/"temp").write_text("999999")
    rows, status, _ = ep.read_linux_thermal_sensors(thermal_root=tmp_path, hwmon_root=tmp_path/"missing")
    assert rows == [] and status == "unavailable"
    monkeypatch.setattr(ep, "IS_WINDOWS", True)
    assert ep.read_linux_thermal_sensors(thermal_root=tmp_path, hwmon_root=tmp_path/"missing")[1] == "unsupported"


def test_sensor_permission_denied_is_distinct(tmp_path, monkeypatch):
    monkeypatch.setattr(ep, "IS_WINDOWS", False)
    zone = tmp_path/"thermal_zone0"
    zone.mkdir()
    original = Path.read_text
    def denied(path, *args, **kwargs):
        if path.name == "temp":
            raise PermissionError()
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", denied)
    assert ep.read_linux_thermal_sensors(thermal_root=tmp_path, hwmon_root=tmp_path/"missing")[1] == "permission_denied"
