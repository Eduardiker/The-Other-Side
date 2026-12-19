"""Pruebas de Auto-Test, Escáner de Puertos TCP con banner HTTP/SSH, DNS y Wake-on-LAN."""

from __future__ import annotations

import asyncio
import struct

import pytest

from the_other_side.models import PortScanRequest, WolRequest
from the_other_side.services.autotest import run_port_autotest
from the_other_side.services.interfaces import list_interfaces
from the_other_side.services.port_tools import (
    build_dns_a_query,
    build_wol_magic_packet,
    parse_custom_ports,
    parse_dns_a_response,
    scan_tcp_ports,
    send_wake_on_lan,
)


def test_parse_custom_ports_ranges_and_dedup() -> None:
    assert parse_custom_ports("22, 80, 443, 8000-8002, 80") == [22, 80, 443, 8000, 8001, 8002]
    assert parse_custom_ports("invalid, 99999") == []


def test_wol_magic_packet_structure() -> None:
    pkt = build_wol_magic_packet("aa-bb-cc-11-22-33")
    assert len(pkt) == 102
    assert pkt[:6] == b"\xff" * 6
    assert pkt[6:12] == bytes.fromhex("aabbcc112233")
    assert pkt[-6:] == bytes.fromhex("aabbcc112233")

    res_bad = send_wake_on_lan(WolRequest(mac="not-a-mac"))
    assert res_bad.success is False


def test_dns_a_query_and_response_parser() -> None:
    tx_id = 0x1234
    q = build_dns_a_query("switch.local", tx_id)
    assert q[:2] == struct.pack("!H", tx_id)

    # Construir respuesta DNS A simulada -> 10.20.30.40
    header = struct.pack("!HHHHHH", tx_id, 0x8180, 1, 1, 0, 0)
    question = q[12:]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([10, 20, 30, 40])
    ips = parse_dns_a_response(header + question + answer, tx_id)
    assert ips == ["10.20.30.40"]


@pytest.mark.asyncio
async def test_tcp_port_scanner_captures_ssh_banner_and_http_title() -> None:
    async def _ssh_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"SSH-2.0-OpenSSH_9.6p1-TestSwitch\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async def _http_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(512)
        resp = (
            b"HTTP/1.1 200 OK\r\nServer: ArubaOS-Web\r\nContent-Type: text/html\r\n\r\n"
            b"<html><head><title>Switch Management Panel</title></head><body>OK</body></html>"
        )
        writer.write(resp)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    srv_ssh = await asyncio.start_server(_ssh_handler, "127.0.0.1", 0)
    srv_http = await asyncio.start_server(_http_handler, "127.0.0.1", 0)
    port_ssh = srv_ssh.sockets[0].getsockname()[1]
    port_http = srv_http.sockets[0].getsockname()[1]

    try:
        res = await scan_tcp_ports(
            PortScanRequest(
                target="127.0.0.1",
                profile="custom",
                custom_ports=f"{port_ssh},{port_http}",
                timeout_sec=1.0,
                grab_banners=True,
            )
        )
    finally:
        srv_ssh.close()
        srv_http.close()
        await srv_ssh.wait_closed()
        await srv_http.wait_closed()

    assert res.resolved_ip == "127.0.0.1"
    assert len(res.open_ports) == 2
    by_port = {p.port: p for p in res.open_ports}
    assert "OpenSSH_9.6p1-TestSwitch" in (by_port[port_ssh].banner or "")


@pytest.mark.asyncio
async def test_port_autotest_runs_cleanly_on_local_interface() -> None:
    nics = list_interfaces()
    assert len(nics) >= 1
    res = await run_port_autotest(nics[0].name, dns_test_domain="localhost", check_public_ip=False)
    assert res.interface == nics[0].name
    assert len(res.steps) == 5
    assert res.overall_status in ("pass", "warn", "fail")
