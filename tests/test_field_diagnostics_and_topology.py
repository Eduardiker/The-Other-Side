"""Pruebas de Path-MTU Discovery, Analizador Wi-Fi (Windows/Linux), Topología ASCII/Mermaid e informes."""

from __future__ import annotations

import os
import subprocess
import sys
from typing import Any

import pytest

from the_other_side.cli import HELP_DOCS, parse_menu_input
from the_other_side.services.field_diagnostics import (
    IP_ICMP_HEADER_BYTES,
    analyze_wifi_channels,
    classify_mtu_diagnosis,
    discover_path_mtu,
    parse_netsh_wifi_output,
    parse_nmcli_wifi_output,
)
from the_other_side.services.reporting import build_markdown_report, build_text_report
from the_other_side.services.topology import (
    build_topology_model,
    render_topology_ascii,
    render_topology_mermaid,
)


@pytest.mark.asyncio
async def test_discover_path_mtu_binary_search_pppoe_and_vpn() -> None:
    # Simular enlace PPPoE con MTU máximo 1492 (payload máximo 1464)
    async def _mock_probe_pppoe(ip: str, payload: int, timeout: float) -> dict[str, Any]:
        ok = payload <= 1464
        return {
            "payload": payload,
            "mtu": payload + IP_ICMP_HEADER_BYTES,
            "ok": ok,
            "rtt_ms": 4.2 if ok else None,
            "reason": "ok" if ok else "fragmentacion",
            "hint_mtu": None,
        }

    res = await discover_path_mtu("127.0.0.1", max_mtu=1500, probe_fn=_mock_probe_pppoe)
    assert res["path_mtu"] == 1492
    assert res["max_payload"] == 1464
    assert res["recommended_mss"] == 1452
    assert res["status"] == "warn"
    assert "PPPoE" in res["diagnosis"]

    # Simular túnel IPSec con MTU 1380 y pista ICMP Frag Needed (mtu = 1380)
    async def _mock_probe_vpn(ip: str, payload: int, timeout: float) -> dict[str, Any]:
        ok = payload <= (1380 - IP_ICMP_HEADER_BYTES)
        return {
            "payload": payload,
            "mtu": payload + IP_ICMP_HEADER_BYTES,
            "ok": ok,
            "rtt_ms": 18.5 if ok else None,
            "reason": "ok" if ok else "fragmentacion",
            "hint_mtu": 1380 if not ok else None,
        }

    res_vpn = await discover_path_mtu("127.0.0.1", max_mtu=1500, probe_fn=_mock_probe_vpn)
    assert res_vpn["path_mtu"] == 1380
    assert res_vpn["recommended_mss"] == 1340
    assert "VPN" in res_vpn["diagnosis"]
    assert classify_mtu_diagnosis(1500)[0] == "ok"
    assert classify_mtu_diagnosis(1200)[0] == "critical"


def test_parse_netsh_spanish_and_channel_recommendation() -> None:
    sample_es = """
Nombre de interfaz : Wi-Fi
Actualmente hay 3 redes visibles.

SSID 1 : Corp-Oficina
    Tipo de red             : Infraestructura
    Autenticación           : WPA2-Personal
    Cifrado                 : CCMP
    BSSID 1                 : 00:1a:1e:44:21:0a
         Señal              : 86%
         Tipo de radio      : 802.11ax
         Banda              : 5 GHz
         Canal              : 36

SSID 2 : Invitados-Open
    Tipo de red             : Infraestructura
    Autenticación           : Abierta
    Cifrado                 : Ninguna
    BSSID 1                 : 74:83:c2:11:22:33
         Señal              : 62%
         Tipo de radio      : 802.11n
         Banda              : 2.4 GHz
         Canal              : 1
    BSSID 2                 : 74:83:c2:11:22:34
         Señal              : 50%
         Tipo de radio      : 802.11n
         Banda              : 2.4 GHz
         Canal              : 6

SSID 3 : Segura-WPA3
    Tipo de red             : Infraestructura
    Autenticación           : WPA3-Personal
    Cifrado                 : GCMP
    BSSID 1                 : dc:a6:32:aa:bb:cc
         Señal              : 74%
         Tipo de radio      : 802.11ax
         Banda              : 2.4 GHz
         Canal              : 1
"""
    nets = parse_netsh_wifi_output(sample_es)
    assert len(nets) == 4
    # Ordenados por señal descendente
    assert nets[0]["ssid"] == "Corp-Oficina"
    assert nets[0]["signal_pct"] == 86
    assert nets[0]["signal_dbm"] == -57
    assert "Aruba" in nets[0]["vendor"]
    assert nets[0]["security_level"] == "OK"

    # Invitados-Open debe marcarse CRITICO
    open_nets = [n for n in nets if n["ssid"] == "Invitados-Open"]
    assert len(open_nets) == 2
    assert all(n["security_level"] == "CRITICO" for n in open_nets)

    # Segura-WPA3 debe marcarse OPTIMO
    wpa3 = [n for n in nets if n["ssid"] == "Segura-WPA3"][0]
    assert wpa3["security_level"] == "OPTIMO"

    # Análisis de canales: ch1 tiene 2 APs, ch6 tiene 1 AP, ch11 tiene 0 -> recomendar ch11
    summary = analyze_wifi_channels(nets)
    assert summary["total_aps"] == 4
    assert summary["unique_ssids"] == 3
    assert summary["recommended_24_channel"] == 11
    assert summary["insecure_count"] == 2


def test_parse_nmcli_linux_wifi_output() -> None:
    sample_nmcli = (
        r"*:Office5G:00\:1A\:1E\:11\:22\:33:Infra:44:5220 MHz:82:WPA2" + "\n"
        r" :LegacyAP:AA\:BB\:CC\:DD\:EE\:FF:Infra:6:2437 MHz:48:WEP" + "\n"
        r" ::11\:22\:33\:44\:55\:66:Infra:11:2462 MHz:30:--" + "\n"
    )
    nets = parse_nmcli_wifi_output(sample_nmcli)
    assert len(nets) == 3
    assert nets[0]["in_use"] is True
    assert nets[0]["bssid"] == "00:1A:1E:11:22:33"
    assert nets[0]["band"] == "5 GHz"
    assert nets[1]["security_level"] == "CRITICO"  # WEP
    assert nets[2]["ssid"] == "<Oculta>"
    assert nets[2]["security_level"] == "CRITICO"  # Open (--)


def test_topology_model_ascii_mermaid_and_reports() -> None:
    payload: dict[str, Any] = {
        "hostname": "tecnico-pc",
        "os_name": "Windows",
        "interface": "Ethernet",
        "neighbors": [
            {
                "protocol": "LLDP",
                "system_name": 'SW-PLANTA-2 "Core"',
                "port_id": "Gi1/0/24",
                "vlan_id": 20,
                "management_ips": ["10.10.20.2"],
                "source_vendor": "Cisco Systems",
            }
        ],
        "arp_entries": [
            {"ip": "10.10.20.1", "mac": "00:11:22:33:44:55", "vendor": "Fortinet", "is_gateway": True},
            {"ip": "10.10.20.50", "mac": "00:40:8C:AA:BB:CC", "vendor": "Axis Communications", "is_gateway": False},
        ],
        "traceroute": {
            "target": "1.1.1.1",
            "hops": [
                {"hop": 1, "ip": "10.10.20.1", "avg_ms": 1.1},
                {"hop": 2, "ip": "1.1.1.1", "hostname": "one.one.one.one", "avg_ms": 11.4},
            ],
        },
        "security_host_audit": {
            "target": "10.10.20.50",
            "resolved_ip": "10.10.20.50",
            "overall_risk": "CRITICO",
            "risk_score": 80,
            "counts": {"CRITICO": 1, "ALTO": 0, "MEDIO": 0, "BAJO": 0, "INFO": 0},
            "findings": [],
        },
        "path_mtu": {
            "target": "1.1.1.1",
            "resolved_ip": "1.1.1.1",
            "status": "warn",
            "path_mtu": 1492,
            "max_payload": 1464,
            "recommended_mss": 1452,
            "diagnosis": "MTU 1492 B (PPPoE).",
        },
        "wifi_scan": {
            "source": "netsh",
            "networks": [
                {
                    "ssid": "Corp-5G",
                    "bssid": "00:1A:1E:44:21:0A",
                    "vendor": "Aruba",
                    "channel": 36,
                    "band": "5 GHz",
                    "signal_pct": 84,
                    "signal_dbm": -58,
                    "security": "WPA2",
                    "security_level": "OK",
                    "in_use": True,
                }
            ],
            "summary": {
                "total_aps": 1,
                "unique_ssids": 1,
                "busiest_channel": "5G ch36 (1 APs)",
                "recommended_24_channel": None,
                "insecure_count": 0,
            },
        },
    }

    model = build_topology_model(payload, nic_meta={"name": "Ethernet", "ipv4": "10.10.20.99", "speed_mbps": 1000})
    assert model["has_rich_data"] is True

    ascii_out = render_topology_ascii(model)
    assert "SW-PLANTA-2" in ascii_out
    assert "Gi1/0/24" in ascii_out
    assert "10.10.20.1" in ascii_out
    assert "[!CRITICO]" in ascii_out
    assert "1492 bytes" in ascii_out

    mmd_out = render_topology_mermaid(model)
    assert mmd_out.startswith("flowchart LR")
    assert 'sw_0["SW-PLANTA-2' in mmd_out
    # Comillas internas escapadas para no romper Mermaid
    assert '""' not in mmd_out
    assert "10.10.20.50" in mmd_out
    assert "RIESGO CRITICO" in mmd_out

    # Verificar informes .md y .txt
    md = build_markdown_report(payload)
    assert "Descubrimiento Path-MTU" in md
    assert "Analizador Wi-Fi" in md
    assert "```mermaid" in md
    assert "flowchart LR" in md

    txt = build_text_report(payload)
    assert "[DESCUBRIMIENTO PATH-MTU -> 1.1.1.1" in txt
    assert "[ANALIZADOR WI-FI]" in txt
    assert "[MAPA DE TOPOLOGIA DE RED]" in txt


def test_cli_14_and_15_help_and_topology_flow() -> None:
    assert parse_menu_input("14?") == ("14", True)
    assert parse_menu_input("15?") == ("15", True)
    assert "14" in HELP_DOCS and "15" in HELP_DOCS

    env = dict(os.environ)
    env["COLUMNS"] = "80"
    proc = subprocess.run(
        [sys.executable, "-m", "the_other_side"],
        input="14?\n15?\n15\nn\nn\n\n0\n",
        text=True,
        capture_output=True,
        timeout=20,
        env=env,
    )
    assert proc.returncode == 0
    assert "Wi-Fi y Path-MTU" in proc.stdout
    assert "Mapa de Topología" in proc.stdout
    assert "Mapa de Topología de Red (ASCII)" in proc.stdout


def test_topology_47_hosts_no_truncation_and_space_pager(monkeypatch: pytest.MonkeyPatch) -> None:
    from io import StringIO
    from rich.console import Console
    from the_other_side import cli as cli_mod

    arp_list = [
        {
            "ip": f"192.168.202.{i}",
            "mac": f"00:11:22:33:44:{i:02X}",
            "vendor": "Routerboard.com (MikroTik)" if i % 2 == 0 else "Desconocido (LAA / privada)",
            "is_gateway": i == 1,
        }
        for i in range(1, 49)
    ]
    payload: dict[str, Any] = {
        "hostname": "LEN-Iker",
        "interface": "Wi-Fi",
        "arp_entries": arp_list,
    }
    model = build_topology_model(payload, nic_meta={"name": "Wi-Fi", "ipv4": "192.168.202.36", "speed_mbps": 52})
    assert len(model["arp_hosts"]) == 47
    ascii_full = render_topology_ascii(model)
    assert "192.168.202.48" in ascii_full
    assert "Routerboard.com (MikroTik)" in ascii_full
    assert "Desconocido (LAA / privada)" in ascii_full
    assert "... y 35 equipos más" not in ascii_full

    # Simular pulsaciones: Espacio (siguiente página), Enter (+1 línea), 'a' (mostrar todo)
    keys = iter([" ", "\n", "a"])
    monkeypatch.setattr(cli_mod, "_read_pager_key", lambda: next(keys, "q"))
    buf = StringIO()
    con = Console(file=buf, width=80, force_terminal=False)
    cli_mod._print_paginated_ascii(con, ascii_full, title="Mapa de Topología de Red (ASCII)", page_size=16)
    rendered = buf.getvalue()
    assert "[Espacio] +página" in rendered
    assert "192.168.202.9" in rendered
    assert "192.168.202.48" in rendered
