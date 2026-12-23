"""Pruebas de los exportadores .md/.txt y de la sesión interactiva en terminal."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from the_other_side.services.reporting import (
    build_markdown_report,
    build_text_report,
    save_report_file,
)


SAMPLE_PAYLOAD = {
    "hostname": "laptop-tecnico",
    "os_name": "Windows",
    "interface": "Ethernet",
    "autotest": {
        "overall_status": "pass",
        "ipv4": "10.10.20.15",
        "gateway_ip": "10.10.20.1",
        "gateway_vendor": "Cisco Systems, Inc.",
        "dhcp_server": "10.10.0.5",
        "public_ip": "198.51.100.10",
        "steps": [
            {"name": "1. Enlace físico (Capa 1)", "status": "pass", "latency_ms": None, "summary": "1000 Mbps Full"},
            {"name": "3. Puerta de enlace (Gateway)", "status": "pass", "latency_ms": 1.2, "summary": "GW OK"},
        ],
    },
    "mac_lookups": [
        {
            "query": "00:1A:1E:11:22:33",
            "mac": "00:1A:1E:11:22:33",
            "oui_prefix": "00:1A:1E",
            "vendor": "Aruba, a Hewlett Packard Enterprise Company",
            "source": "builtin",
            "device_hint": "Equipo de red",
        }
    ],
    "ping_summary": {
        "target": "10.10.20.1",
        "resolved_ip": "10.10.20.1",
        "sent": 5,
        "received": 5,
        "loss_pct": 0.0,
        "min_ms": 0.8,
        "avg_ms": 1.1,
        "max_ms": 1.6,
        "jitter_ms": 0.2,
    },
}


def test_markdown_and_text_reports_and_save(tmp_path: Path) -> None:
    md = build_markdown_report(SAMPLE_PAYLOAD)
    assert "# Informe de Diagnóstico de Red — The Other Side" in md
    assert "Aruba" in md
    assert "10.10.20.1" in md

    txt = build_text_report(SAMPLE_PAYLOAD)
    assert "THE OTHER SIDE - INFORME DE DIAGNOSTICO DE RED" in txt
    assert "[AUTO-TEST INTEGRAL]" in txt
    assert "[CONSULTAS MAC / OUI]" in txt
    assert "[MONITOR PING -> 10.10.20.1]" in txt

    md_path = save_report_file(SAMPLE_PAYLOAD, fmt="md", output_path=tmp_path / "prueba_campo")
    txt_path = save_report_file(SAMPLE_PAYLOAD, fmt="txt", output_path=tmp_path / "prueba_campo")
    assert md_path.exists() and md_path.suffix == ".md"
    assert txt_path.exists() and txt_path.suffix == ".txt"
    assert "Aruba" in md_path.read_text(encoding="utf-8")
    assert "Aruba" in txt_path.read_text(encoding="utf-8")


def test_interactive_terminal_mac_lookup_and_txt_export(tmp_path: Path) -> None:
    export_file = tmp_path / "resultado_mac.txt"
    # Flujo simulado en stdin:
    # 3? (ayuda contextual) -> 4 (MAC/OUI) -> MAC -> n (offline) -> t (exportar .txt) -> ruta -> 0 (Salir)
    scripted_input = f"3?\n4\n00:1A:1E:44:21:0A\nn\nt\n{export_file}\n0\n"

    proc = subprocess.run(
        [sys.executable, "-m", "the_other_side"],
        input=scripted_input,
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    assert "THE OTHER SIDE" in proc.stdout
    assert "Ayuda" in proc.stdout and "Npcap" in proc.stdout
    assert "Aruba" in proc.stdout
    assert export_file.exists()
    content = export_file.read_text(encoding="utf-8")
    assert "00:1A:1E:44:21:0A" in content
    assert "Aruba" in content


def test_detect_is_wireless_and_adaptive_wifi_menu(monkeypatch) -> None:
    from io import StringIO
    from rich.console import Console
    from the_other_side import cli as cli_mod
    from the_other_side.models import NicInfo
    from the_other_side.services.interfaces import detect_is_wireless

    assert detect_is_wireless("Wi-Fi") is True
    assert detect_is_wireless("Conexión de red inalámbrica") is True
    assert detect_is_wireless("wlp3s0") is True
    assert detect_is_wireless("MiRedCasa", windows_wlan_names={"miredcasa"}) is True
    assert detect_is_wireless("Ethernet") is False
    assert detect_is_wireless("enp0s3") is False

    wifi_nic = NicInfo(
        name="Wi-Fi",
        is_up=True,
        speed_mbps=52,
        duplex="unknown",
        mtu=1500,
        ipv4=["192.168.202.36"],
        gateway="192.168.202.1",
        is_wireless=True,
    )
    eth_nic = NicInfo(
        name="Ethernet",
        is_up=True,
        speed_mbps=1000,
        duplex="full",
        mtu=1500,
        ipv4=["10.10.20.99"],
        gateway="10.10.20.1",
        is_wireless=False,
    )

    monkeypatch.setattr(cli_mod, "list_interfaces", lambda: [wifi_nic, eth_nic])

    # 1. En interfaz Wi-Fi: aparece barra superior Configuración con [C] UNA sola vez y se ocultan opciones de cable (2, 3, 13)
    import re
    sess = cli_mod.TerminalSession(selected_interface="Wi-Fi")
    buf_wifi = StringIO()
    cli_mod._render_main_menu(Console(file=buf_wifi, width=80, force_terminal=False), sess)
    out_wifi = buf_wifi.getvalue()
    assert "Configuración · Modo Inalámbrico (Wi-Fi)" in out_wifi
    assert out_wifi.count("[C]") == 1
    assert "Enlace y Cable TDR" not in out_wifi
    assert "LLDP / CDP (Switch)" not in out_wifi
    assert "Monitor Cable / Flaps" not in out_wifi
    assert "Wi-Fi y Path-MTU" in out_wifi
    assert "Perfilar IPs (Masivo 360°)" in out_wifi
    wifi_keys = re.findall(r"\[\s*([0-9]+|[A-Z?])\]", out_wifi)
    assert len(wifi_keys) == len(set(wifi_keys)), f"Claves duplicadas en Wi-Fi: {wifi_keys}"

    # 2. Al cambiar a Ethernet (Cable): [C] sigue apareciendo UNA sola vez y reaparecen las opciones de cable (2, 3, 13)
    sess.selected_interface = "Ethernet"
    buf_eth = StringIO()
    cli_mod._render_main_menu(Console(file=buf_eth, width=80, force_terminal=False), sess)
    out_eth = buf_eth.getvalue()
    assert "Configuración · Modo Cable" in out_eth
    assert out_eth.count("[C]") == 1
    assert "Enlace y Cable TDR" in out_eth
    assert "LLDP / CDP (Switch)" in out_eth
    assert "Monitor Cable / Flaps" in out_eth
    eth_keys = re.findall(r"\[\s*([0-9]+|[A-Z?])\]", out_eth)
    assert len(eth_keys) == len(set(eth_keys)), f"Claves duplicadas en Cable: {eth_keys}"
