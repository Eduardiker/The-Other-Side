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
