"""Pruebas de calculadora CIDR/subredes, inspector HTTP/TLS, ayuda contextual y link snapshot."""

from __future__ import annotations

import asyncio

import pytest

from the_other_side.cli import HELP_DOCS, parse_menu_input
from the_other_side.services.interfaces import list_interfaces
from the_other_side.services.net_utils import calculate_subnet, inspect_http_tls, snapshot_link_state


def test_parse_menu_input_help_syntax() -> None:
    assert parse_menu_input("?") == ("?", True)
    assert parse_menu_input("3?") == ("3", True)
    assert parse_menu_input("?11") == ("11", True)
    assert parse_menu_input("d?") == ("d", True)
    assert parse_menu_input("help 13") == ("13", True)
    assert parse_menu_input("3") == ("3", False)
    assert "3" in HELP_DOCS and "13" in HELP_DOCS and "d" in HELP_DOCS


def test_calculate_subnet_cidr_and_split() -> None:
    info = calculate_subnet("192.168.10.45/26", split_prefix=28)
    assert info["network"] == "192.168.10.0"
    assert info["broadcast"] == "192.168.10.63"
    assert info["netmask"] == "255.255.255.192"
    assert info["wildcard"] == "0.0.0.63"
    assert info["first_usable"] == "192.168.10.1"
    assert info["last_usable"] == "192.168.10.62"
    assert info["usable_hosts"] == 62
    assert "RFC 1918" in info["scope"]
    assert len(info["subnets"]) == 4

    # Formato IP + máscara decimal
    info2 = calculate_subnet("10.0.0.1 255.255.255.254")
    assert info2["prefix"] == 31
    assert info2["usable_hosts"] == 2


@pytest.mark.asyncio
async def test_inspect_http_local_server() -> None:
    async def _handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1024)
        writer.write(
            b"HTTP/1.1 200 OK\r\nServer: InfraSwitch-HTTP\r\nContent-Type: text/html\r\n\r\n"
            b"<html><head><title>Switch WebUI</title></head><body>ok</body></html>"
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        res = await inspect_http_tls(f"http://127.0.0.1:{port}/status", timeout=2.0)
    finally:
        srv.close()
        await srv.wait_closed()

    assert res["status_code"] == 200
    assert res["server"] == "InfraSwitch-HTTP"
    assert res["http_title"] == "Switch WebUI"
    assert res["tcp_ms"] is not None
    assert res["ttfb_ms"] is not None


def test_snapshot_link_state() -> None:
    nics = list_interfaces()
    assert nics
    snap = snapshot_link_state(nics[0].name)
    assert snap is not None
    assert snap["interface"] == nics[0].name
