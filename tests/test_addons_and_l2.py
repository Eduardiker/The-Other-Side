"""Pruebas del centro de complementos (addons) y filtros nativos de captura L2."""

from __future__ import annotations

import json
import struct
from pathlib import Path

from the_other_side.services.addons import get_addons_status, load_iana_ports_cache
from the_other_side.services.l2_capture import _is_lldp_or_cdp_frame


def test_l2_frame_filter_detects_lldp_vlan_and_cdp() -> None:
    lldp = bytes.fromhex("0180c200000e") + bytes.fromhex("001122334455") + struct.pack("!H", 0x88CC) + b"\x00\x00"
    assert _is_lldp_or_cdp_frame(lldp) is True

    lldp_vlan = (
        bytes.fromhex("0180c200000e")
        + bytes.fromhex("001122334455")
        + struct.pack("!HHH", 0x8100, 10, 0x88CC)
        + b"\x00\x00"
    )
    assert _is_lldp_or_cdp_frame(lldp_vlan) is True

    cdp = bytes.fromhex("01000ccccccc") + bytes.fromhex("001122334455") + struct.pack("!H", 0x0040) + b"\xaa\xaa"
    assert _is_lldp_or_cdp_frame(cdp) is True

    ipv4 = bytes.fromhex("ffffffffffff") + bytes.fromhex("001122334455") + struct.pack("!H", 0x0800) + b"\x45\x00"
    assert _is_lldp_or_cdp_frame(ipv4) is False


def test_addons_status_and_iana_cache(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("THE_OTHER_SIDE_CACHE_DIR", str(tmp_path))
    iana_file = tmp_path / "iana_ports.json"
    iana_file.write_text(json.dumps({"1883": "mqtt", "8291": "winbox"}), encoding="utf-8")

    loaded = load_iana_ports_cache()
    assert loaded[1883] == "mqtt"
    assert loaded[8291] == "winbox"

    st = get_addons_status()
    assert st["iana_ports_count"] == 2
    assert st["oui_builtin_count"] > 100
