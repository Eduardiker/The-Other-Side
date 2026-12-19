"""Pruebas de decodificación de tramas Ethernet LLDP y Cisco CDP."""

from __future__ import annotations

import socket
import struct

from the_other_side.services.discovery import parse_raw_ethernet_frame


def _lldp_tlv(tlv_type: int, value: bytes) -> bytes:
    header = ((tlv_type & 0x7F) << 9) | (len(value) & 0x1FF)
    return struct.pack("!H", header) + value


def test_parse_lldp_ethernet_frame() -> None:
    dst = bytes.fromhex("0180c200000e")
    src = bytes.fromhex("001a1e112233")
    ethertype = struct.pack("!H", 0x88CC)

    payload = b"".join([
        _lldp_tlv(1, b"\x04" + src),  # Chassis ID (MAC)
        _lldp_tlv(2, b"\x05" + b"GigabitEthernet1/0/24"),  # Port ID
        _lldp_tlv(3, struct.pack("!H", 120)),  # TTL
        _lldp_tlv(4, b"Uplink Rack Planta 2"),  # Port Desc
        _lldp_tlv(5, b"SW-ARUBA-P2"),  # Sys Name
        _lldp_tlv(6, b"ArubaOS-CX 10.10"),  # Sys Desc
        _lldp_tlv(7, struct.pack("!HH", 0x0014, 0x0004)),  # Bridge enabled
        _lldp_tlv(8, b"\x05\x01" + socket.inet_aton("10.20.0.10") + b"\x02\x00\x00\x00\x01\x00"),  # Mgmt IP
        _lldp_tlv(127, b"\x00\x80\xc2\x01" + struct.pack("!H", 30)),  # IEEE 802.1 PVID=30
        _lldp_tlv(127, b"\x00\x12\x0f\x02\x06\x01\x04"),  # IEEE 802.3 PoE enabled class 4
        _lldp_tlv(0, b""),
    ])

    nb = parse_raw_ethernet_frame(dst + src + ethertype + payload, "eth0")
    assert nb is not None
    assert nb.protocol == "LLDP"
    assert nb.system_name == "SW-ARUBA-P2"
    assert nb.port_id == "GigabitEthernet1/0/24"
    assert nb.management_ips == ["10.20.0.10"]
    assert nb.vlan_id == 30
    assert "Switch (Bridge)" in nb.capabilities
    assert nb.poe_info and "PoE" in nb.poe_info
    assert "Aruba" in (nb.source_vendor or "")


def _cdp_tlv(tlv_type: int, value: bytes) -> bytes:
    return struct.pack("!HH", tlv_type, 4 + len(value)) + value


def test_parse_cdp_ethernet_frame() -> None:
    dst = bytes.fromhex("01000ccccccc")
    src = bytes.fromhex("00000c998877")
    llc_snap = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00"

    addr_val = struct.pack("!I", 1) + b"\x01\x01\xcc" + struct.pack("!H", 4) + socket.inet_aton("172.16.1.5")
    cdp_body = b"\x02\xb4\x00\x00" + b"".join([
        _cdp_tlv(0x0001, b"SW-CISCO-CORE"),
        _cdp_tlv(0x0002, addr_val),
        _cdp_tlv(0x0003, b"GigabitEthernet0/12"),
        _cdp_tlv(0x0004, struct.pack("!I", 0x00000009)),  # Router + Switch
        _cdp_tlv(0x0006, b"cisco WS-C2960X-48FPS-L"),
        _cdp_tlv(0x000A, struct.pack("!H", 12)),
        _cdp_tlv(0x000B, b"\x01"),
    ])

    length_field = struct.pack("!H", len(llc_snap) + len(cdp_body))
    nb = parse_raw_ethernet_frame(dst + src + length_field + llc_snap + cdp_body, "eth0")
    assert nb is not None
    assert nb.protocol == "CDP"
    assert nb.system_name == "SW-CISCO-CORE"
    assert nb.port_id == "GigabitEthernet0/12"
    assert nb.platform == "cisco WS-C2960X-48FPS-L"
    assert nb.management_ips == ["172.16.1.5"]
    assert nb.vlan_id == 12
    assert nb.duplex == "Full"
    assert "Switch" in nb.capabilities
