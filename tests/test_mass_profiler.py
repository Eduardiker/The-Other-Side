"""Pruebas del Perfilador Masivo de IPs 360° (parsing rangos/archivos, NetBIOS UDP/137, SNMP, Excel CSV y CLI)."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from the_other_side.cli import HELP_DOCS, parse_menu_input
from the_other_side.services.mass_profiler import (
    classify_device_fingerprint,
    extract_ip_targets,
    parse_nbstat_response,
    probe_netbios_name,
    profile_ips_batch,
)
from the_other_side.services.reporting import (
    build_markdown_report,
    build_mass_profile_csv,
    build_text_report,
    save_mass_profile_csv,
)
from the_other_side.services.snmp_l2 import (
    OID_SYS_DESCR,
    OID_SYS_NAME,
    PDU_GET_REQUEST,
    PDU_GET_RESPONSE,
    decode_oid,
    decode_tlv,
    encode_octet_string,
    encode_snmp_packet,
    encode_tlv,
)
from the_other_side.services.topology import build_topology_model


def _build_mock_nbstat_packet(name: str, domain: str, mac_bytes: bytes) -> bytes:
    """Construye una respuesta NetBIOS Node Status (UDP/137) válida según RFC 1002."""
    header = b"\x81\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00"
    qname = b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
    rr_meta = b"\x00\x21\x00\x01\x00\x00\x00\x00\x00\x2b"
    entry_host = name.ljust(15)[:15].encode("ascii") + b"\x00" + b"\x04\x00"   # unique
    entry_dom = domain.ljust(15)[:15].encode("ascii") + b"\x00" + b"\x84\x00"  # group
    return header + qname + rr_meta + bytes([2]) + entry_host + entry_dom + mac_bytes


class _MockNbnsServer(asyncio.DatagramProtocol):
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport:
            self.transport.sendto(self.payload, addr)


class _MockSnmpInfoAgent(asyncio.DatagramProtocol):
    def __init__(self, community: str, sys_name: str, sys_descr: str) -> None:
        self.community = community
        self.mib = {OID_SYS_NAME: sys_name, OID_SYS_DESCR: sys_descr}
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        _, msg_body, _ = decode_tlv(data, 0)
        _, _, pos = decode_tlv(msg_body, 0)
        _, comm_raw, pos = decode_tlv(msg_body, pos)
        if comm_raw.decode("utf-8", errors="ignore") != self.community:
            return
        pdu_tag, pdu_body, _ = decode_tlv(msg_body, pos)
        if pdu_tag != PDU_GET_REQUEST:
            return
        _, req_raw, p = decode_tlv(pdu_body, 0)
        req_id = int.from_bytes(req_raw, "big", signed=True)
        _, _, p = decode_tlv(pdu_body, p)
        _, _, p = decode_tlv(pdu_body, p)
        _, vblist_raw, _ = decode_tlv(pdu_body, p)

        resp_vbs: list[tuple[str, bytes]] = []
        vp = 0
        while vp < len(vblist_raw):
            _, vb_raw, vp = decode_tlv(vblist_raw, vp)
            _, oid_raw, _ = decode_tlv(vb_raw, 0)
            oid = decode_oid(oid_raw)
            if oid in self.mib:
                resp_vbs.append((oid, encode_octet_string(self.mib[oid])))
            else:
                resp_vbs.append((oid, encode_tlv(0x80, b"")))
        if self.transport:
            self.transport.sendto(encode_snmp_packet(self.community, PDU_GET_RESPONSE, req_id, resp_vbs), addr)


def test_extract_ip_targets_ranges_cidr_paste_and_file(tmp_path: Path) -> None:
    ips, cidrs, _ = extract_ip_targets("192.168.202.111, 192.168.202.9, 192.168.202.1-3, 192.168.202.18")
    assert cidrs == []
    # Orden numérico estricto de IPv4 (.1, .2, .3, .9, .18, .111)
    assert ips == [
        "192.168.202.1",
        "192.168.202.2",
        "192.168.202.3",
        "192.168.202.9",
        "192.168.202.18",
        "192.168.202.111",
    ]

    ips_cidr, cidrs2, _ = extract_ip_targets("10.0.0.0/30")
    assert cidrs2 == ["10.0.0.0/30"]
    assert ips_cidr == ["10.0.0.1", "10.0.0.2"]

    ip_file = tmp_path / "lista.txt"
    ip_file.write_text("Router: 10.1.1.20\nSwitch: 10.1.1.2\n10.1.1.5-6\n", encoding="utf-8")
    ips_f, _, _ = extract_ip_targets(str(ip_file))
    assert ips_f == ["10.1.1.2", "10.1.1.5", "10.1.1.6", "10.1.1.20"]


@pytest.mark.asyncio
async def test_netbios_parser_and_udp_probe() -> None:
    pkt = _build_mock_nbstat_packet("SRV-AD01", "CORP", bytes.fromhex("001A1E44210A"))
    parsed = parse_nbstat_response(pkt)
    assert parsed["name"] == "SRV-AD01"
    assert parsed["domain"] == "CORP"
    assert parsed["mac"] == "00:1A:1E:44:21:0A"

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _MockNbnsServer(pkt),
        local_addr=("127.0.0.1", 0),
    )
    nb_port = transport.get_extra_info("sockname")[1]
    try:
        live = await probe_netbios_name("127.0.0.1", port=nb_port, timeout_sec=0.8)
        assert live["name"] == "SRV-AD01"
        assert live["domain"] == "CORP"
        assert live["mac"] == "00:1A:1E:44:21:0A"
    finally:
        transport.close()


@pytest.mark.asyncio
async def test_profile_ips_batch_end_to_end_and_csv_export(tmp_path: Path) -> None:
    # Servidor TCP HTTP simulado
    async def _http_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(256)
        writer.write(b"HTTP/1.1 200 OK\r\nServer: MikroTik\r\n\r\n<html><title>RouterOS Panel</title></html>")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    tcp_server = await asyncio.start_server(_http_handler, "127.0.0.1", 0)
    http_port = tcp_server.sockets[0].getsockname()[1]

    loop = asyncio.get_running_loop()
    nb_pkt = _build_mock_nbstat_packet("MK-CORE", "OFICINA", bytes.fromhex("4C5E0C112233"))
    nb_tr, _ = await loop.create_datagram_endpoint(lambda: _MockNbnsServer(nb_pkt), local_addr=("127.0.0.1", 0))
    nb_port = nb_tr.get_extra_info("sockname")[1]

    snmp_tr, _ = await loop.create_datagram_endpoint(
        lambda: _MockSnmpInfoAgent("public", "RTR-MIKROTIK-01", "RouterOS RB4011"),
        local_addr=("127.0.0.1", 0),
    )
    snmp_port = snmp_tr.get_extra_info("sockname")[1]

    try:
        res = await profile_ips_batch(
            "127.0.0.1",
            snmp_communities=("public",),
            snmp_port=snmp_port,
            nbns_port=nb_port,
            ports=[http_port],
            timeout_sec=0.7,
            do_ping=False,
        )
        assert res["total_targets"] == 1
        assert res["alive_count"] == 1
        host = res["hosts"][0]
        assert host["ip"] == "127.0.0.1"
        assert host["name"] == "RTR-MIKROTIK-01"
        assert host["netbios_name"] == "MK-CORE"
        assert host["snmp_community"] == "public"
        assert host["device_type"] == "Router/SW MikroTik"
        assert host["risk"] == "ALTO"
        assert any("SNMP por defecto" in s["title"] for s in res["hardening_snippets"])

        # CSV para Excel con BOM UTF-8
        csv_text = build_mass_profile_csv(res)
        assert "IP;Estado;RTT_ms" in csv_text
        assert "RTR-MIKROTIK-01" in csv_text
        csv_file = save_mass_profile_csv(res, output_path=tmp_path / "out.csv")
        raw_bytes = csv_file.read_bytes()
        assert raw_bytes.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM para Excel

        # Informes MD y TXT + Topología
        payload: dict[str, Any] = {"hostname": "tecnico", "os_name": "Windows", "interface": "Eth", "mass_profile": res}
        md = build_markdown_report(payload)
        assert "Perfilado Masivo de IPs 360" in md
        assert "RTR-MIKROTIK-01" in md
        txt = build_text_report(payload)
        assert "[PERFILADO MASIVO DE IPs 360" in txt
        topo = build_topology_model(payload)
        assert topo["has_rich_data"] is True
    finally:
        tcp_server.close()
        await tcp_server.wait_closed()
        nb_tr.close()
        snmp_tr.close()


def test_device_fingerprinting_categories() -> None:
    assert classify_device_fingerprint("Routerboard.com (MikroTik)", [23, 8291], [], None, None, 64) == "Router/SW MikroTik"
    assert classify_device_fingerprint("D&M Holdings Inc.", [23, 80], [], None, None, 64) == "Equipo AV / Audio"
    assert classify_device_fingerprint("CLOUD NETWORK TECH", [80], [], None, None, 64) == "Switch / Red / AP"
    assert classify_device_fingerprint("HP Inc.", [9100], [], None, None, 64) == "Impresora"
    assert classify_device_fingerprint("Dell Inc.", [135, 445, 3389], [], None, "SRV-SQL", 128) == "Servidor Windows"


def test_cli_16_help_and_mass_profile_flow(tmp_path: Path) -> None:
    assert parse_menu_input("16?") == ("16", True)
    assert "16" in HELP_DOCS

    csv_dest = tmp_path / "cli_mass.csv"
    env = dict(os.environ)
    env["COLUMNS"] = "80"
    proc = subprocess.run(
        [sys.executable, "-m", "the_other_side"],
        input=f"16?\n16\n127.0.0.1\nno\nc\n{csv_dest}\n0\n",
        text=True,
        capture_output=True,
        timeout=25,
        env=env,
    )
    assert proc.returncode == 0
    assert "Perfilar IPs (Masivo 360°)" in proc.stdout
    assert "Perfilado Masivo de IPs (360°)" in proc.stdout
    assert csv_dest.is_file()
    assert "127.0.0.1" in csv_dest.read_text(encoding="utf-8-sig")
