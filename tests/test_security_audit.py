"""Pruebas del módulo defensivo de ciberseguridad (exposición, SNMP por defecto, informes y CLI)."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from typing import Any

import pytest

from the_other_side.cli import HELP_DOCS, parse_menu_input
from the_other_side.services import security_audit
from the_other_side.services.reporting import build_markdown_report, build_text_report
from the_other_side.services.security_audit import (
    _compute_overall_risk,
    audit_host_exposure,
    audit_snmp_defaults_batch,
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


class _MultiCommunitySnmpAgent(asyncio.DatagramProtocol):
    """Agente SNMPv2c UDP de prueba que responde a las comunidades configuradas."""

    def __init__(self, communities: set[str], sys_name: str, sys_descr: str) -> None:
        self.communities = communities
        self.mib = {OID_SYS_NAME: sys_name, OID_SYS_DESCR: sys_descr}
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        _, msg_body, _ = decode_tlv(data, 0)
        _, _, pos = decode_tlv(msg_body, 0)  # version
        _, comm_raw, pos = decode_tlv(msg_body, pos)
        comm = comm_raw.decode("utf-8", errors="ignore")
        if comm not in self.communities:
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

        pkt = encode_snmp_packet(comm, PDU_GET_RESPONSE, req_id, resp_vbs)
        if self.transport:
            self.transport.sendto(pkt, addr)


def test_compute_overall_risk_levels() -> None:
    assert _compute_overall_risk([]) == ("LIMPIO", 0)
    assert _compute_overall_risk([{"severity": "INFO"}])[0] == "INFO"
    assert _compute_overall_risk([{"severity": "MEDIO"}])[0] == "MEDIO"
    assert _compute_overall_risk([{"severity": "ALTO"}])[0] == "ALTO"
    risk, score = _compute_overall_risk([{"severity": "CRITICO"}, {"severity": "ALTO"}])
    assert risk == "CRITICO"
    assert score >= 80


@pytest.mark.asyncio
async def test_audit_host_exposure_and_default_snmp(monkeypatch: pytest.MonkeyPatch) -> None:
    # Servidor TCP simulado en puerto efímero simulando un servicio de riesgo (Telnet)
    async def _handle_telnet(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"Welcome to Legacy Switch Telnet\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    tcp_server = await asyncio.start_server(_handle_telnet, "127.0.0.1", 0)
    tcp_port = tcp_server.sockets[0].getsockname()[1]

    # Agente UDP SNMP simulado respondiendo a 'public' y 'private'
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _MultiCommunitySnmpAgent({"public", "private"}, "SW-ACCESO-02", "Cisco IOS Switch"),
        local_addr=("127.0.0.1", 0),
    )
    udp_port = transport.get_extra_info("sockname")[1]

    patched_rules = dict(security_audit.AUDIT_TCP_RULES)
    patched_rules[tcp_port] = {
        "service": "Telnet (Sim)",
        "severity": "CRITICO",
        "reason": "Servicio en texto claro.",
        "remediation": "Deshabilitar Telnet y usar SSHv2.",
    }
    monkeypatch.setattr(security_audit, "AUDIT_TCP_RULES", patched_rules)

    try:
        res = await audit_host_exposure(
            "127.0.0.1",
            check_snmp_defaults=True,
            snmp_port=udp_port,
            timeout_sec=0.8,
            ports_subset=[tcp_port],
        )
        assert res["resolved_ip"] == "127.0.0.1"
        assert res["overall_risk"] == "CRITICO"
        assert res["counts"]["CRITICO"] == 2  # Telnet + SNMP private
        assert res["counts"]["ALTO"] == 1     # SNMP public
        services = [f["service"] for f in res["findings"]]
        assert "Telnet (Sim)" in services
        assert "SNMPv2c ('private')" in services
        assert "SNMPv2c ('public')" in services

        # Probar lote SNMP directamente
        batch = await audit_snmp_defaults_batch(["127.0.0.1"], port=udp_port, timeout_sec=0.8)
        assert batch["checked_count"] == 1
        assert batch["vulnerable_count"] == 1
        assert len(batch["hits"]) == 2
        assert batch["hits"][0]["community"] == "private"  # CRITICO primero
        assert batch["hits"][0]["sys_name"] == "SW-ACCESO-02"
        assert batch["hits"][1]["community"] == "public"
    finally:
        tcp_server.close()
        await tcp_server.wait_closed()
        transport.close()


def test_security_reports_markdown_and_txt() -> None:
    payload: dict[str, Any] = {
        "hostname": "laptop-tecnico",
        "os_name": "Windows",
        "interface": "Ethernet",
        "security_host_audit": {
            "target": "10.0.0.1",
            "resolved_ip": "10.0.0.1",
            "overall_risk": "CRITICO",
            "risk_score": 80,
            "counts": {"CRITICO": 1, "ALTO": 1, "MEDIO": 0, "BAJO": 0, "INFO": 0},
            "findings": [
                {
                    "port": 23,
                    "protocol": "TCP",
                    "service": "Telnet",
                    "severity": "CRITICO",
                    "evidence": "SwitchOS login:",
                    "reason": "Texto claro.",
                    "remediation": "Deshabilitar Telnet y usar SSHv2.",
                },
                {
                    "port": 161,
                    "protocol": "UDP",
                    "service": "SNMPv2c ('public')",
                    "severity": "ALTO",
                    "evidence": "SW-CORE",
                    "reason": "Comunidad por defecto.",
                    "remediation": "Migrar a SNMPv3.",
                },
            ],
        },
        "security_lan_audit": {
            "scope": "10.0.0.0/24",
            "hosts_checked": 12,
            "hosts_with_findings": 1,
            "counts": {"CRITICO": 1, "ALTO": 0, "MEDIO": 0, "BAJO": 0, "INFO": 0},
            "hosts": [
                {
                    "target": "10.0.0.1",
                    "resolved_ip": "10.0.0.1",
                    "overall_risk": "CRITICO",
                    "risk_score": 80,
                    "vendor": "Cisco Systems",
                    "mac": "00:11:22:33:44:55",
                    "findings": [{"port": 23, "protocol": "TCP", "service": "Telnet"}],
                }
            ],
        },
        "security_snmp_audit": {
            "checked_count": 2,
            "vulnerable_count": 1,
            "hits": [
                {
                    "host": "10.0.0.1",
                    "community": "private",
                    "severity": "CRITICO",
                    "sys_name": "SW-CORE",
                    "sys_descr": "Catalyst 2960",
                    "remediation": "Migrar a SNMPv3.",
                }
            ],
        },
    }

    md = build_markdown_report(payload)
    assert "Auditoría de Exposición" in md
    assert "Telnet" in md
    assert "SNMP por Defecto" in md
    assert "SW-CORE" in md

    txt = build_text_report(payload)
    assert "[AUDITORIA DE EXPOSICION -> 10.0.0.1" in txt
    assert "[AUDITORIA DE EXPOSICION LAN -> 10.0.0.0/24]" in txt
    assert "[COMPROBACION SNMP POR DEFECTO (public / private)]" in txt
    assert "comunidad='private'" in txt


def test_cli_cyber_help_and_submenu_flow() -> None:
    assert parse_menu_input("s?") == ("s", True)
    assert "s" in HELP_DOCS

    env = dict(os.environ)
    env["COLUMNS"] = "80"
    proc = subprocess.run(
        [sys.executable, "-m", "the_other_side"],
        input="s?\ns\n1?\n0\n0\n",
        text=True,
        capture_output=True,
        timeout=20,
        env=env,
    )
    assert proc.returncode == 0
    assert "Ciber / Auditoría" in proc.stdout
    assert "Auditoría defensiva" in proc.stdout or "Ciber / Auditoría Defensiva" in proc.stdout
    assert "SNMP por defecto" in proc.stdout
