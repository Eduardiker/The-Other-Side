"""Generación de informes de campo en Markdown a partir de diagnósticos capturados."""

from __future__ import annotations

import datetime
from typing import Any


def build_markdown_report(payload: dict[str, Any]) -> str:
    """Genera un informe técnico limpio en Markdown listo para adjuntar a un ticket o incidencia."""
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines: list[str] = [
        "# Informe de Diagnóstico de Red — The Other Side",
        "",
        f"- **Fecha y hora:** {ts}",
        f"- **Equipo técnico:** {payload.get('hostname', 'N/D')} ({payload.get('os_name', 'N/D')})",
        f"- **Interfaz analizada:** `{payload.get('interface', 'N/D')}`",
        "",
    ]

    cable = payload.get("cable")
    if isinstance(cable, dict):
        lines.extend([
            "## 1. Enlace Físico y Diagnóstico de Cable",
            "",
            f"- **Estado global:** `{cable.get('overall_status', 'unknown')}`",
            f"- **Enlace detectado:** {'Sí' if cable.get('link_detected') else 'No'}",
            f"- **Velocidad / Dúplex:** {cable.get('speed_mbps', 0)} Mbps / {cable.get('duplex', 'unknown')}",
            f"- **Errores RX / TX:** {cable.get('rx_errors', 0)} / {cable.get('tx_errors', 0)}",
            f"- **TDR hardware:** {'Sí' if cable.get('tdr_supported') else 'No (heurístico)'}",
            "",
        ])
        pairs = cable.get("pairs") or []
        if pairs:
            lines.append("| Par | Pines | Estado | Distancia fallo |")
            lines.append("|---|---|---|---|")
            for p in pairs:
                dist = f"{p['fault_length_m']:.1f} m" if p.get("fault_length_m") is not None else "—"
                lines.append(f"| {p.get('pair')} | {p.get('pins')} | {p.get('status_label')} | {dist} |")
            lines.append("")
        for f in cable.get("findings") or []:
            lines.append(f"- {f}")
        lines.append("")

    neighbors = payload.get("neighbors") or []
    if neighbors:
        lines.extend(["## 2. Al Otro Lado del Cable (LLDP / CDP)", ""])
        for nb in neighbors:
            lines.append(f"### [{nb.get('protocol')}] {nb.get('system_name') or nb.get('source_mac')}")
            lines.append(f"- **Puerto remoto:** `{nb.get('port_id') or 'N/D'}` ({nb.get('port_description') or '—'})")
            lines.append(f"- **MAC origen:** `{nb.get('source_mac')}` ({nb.get('source_vendor') or 'Desconocido'})")
            lines.append(f"- **IPs de gestión:** {', '.join(nb.get('management_ips') or ['—'])}")
            lines.append(f"- **VLAN nativa / Voz:** {nb.get('vlan_id') or '—'} / {nb.get('voice_vlan_id') or '—'}")
            if nb.get("platform"):
                lines.append(f"- **Plataforma:** {nb['platform']}")
            if nb.get("poe_info"):
                lines.append(f"- **PoE:** {nb['poe_info']}")
            lines.append("")

    arp_entries = payload.get("arp_entries") or []
    if arp_entries:
        lines.extend([
            "## 3. Vecinos ARP Descubiertos en el Segmento",
            "",
            "| IP | MAC | Fabricante | Rol |",
            "|---|---|---|---|",
        ])
        for e in arp_entries[:60]:
            role = "Gateway" if e.get("is_gateway") else ("LAA/Privada" if e.get("is_locally_administered") else "Host")
            lines.append(f"| `{e.get('ip')}` | `{e.get('mac')}` | {e.get('vendor')} | {role} |")
        lines.append("")

    traceroute = payload.get("traceroute")
    if isinstance(traceroute, dict) and traceroute.get("hops"):
        lines.extend([
            f"## 4. Saltos de Red y Tiempos (MTR -> `{traceroute.get('target')}`)",
            "",
            "| Salto | IP | Hostname | Pérdida | Media | Mín | Máx | Jitter |",
            "|---|---|---|---|---|---|---|---|",
        ])
        for h in traceroute["hops"]:
            avg = f"{h['avg_ms']} ms" if h.get("avg_ms") is not None else "*"
            mn = f"{h['min_ms']} ms" if h.get("min_ms") is not None else "—"
            mx = f"{h['max_ms']} ms" if h.get("max_ms") is not None else "—"
            jit = f"{h['jitter_ms']} ms" if h.get("jitter_ms") is not None else "—"
            lines.append(f"| {h['hop']} | `{h.get('ip') or '*'}` | {h.get('hostname') or '—'} | {h.get('loss_pct', 0)}% | {avg} | {mn} | {mx} | {jit} |")
        lines.append("")

    snmp = payload.get("snmp_trace")
    if isinstance(snmp, dict) and snmp.get("hops"):
        lines.extend([
            f"## 5. Traza de Saltos L2 entre Switches (MAC `{snmp.get('target_mac')}` — {snmp.get('target_vendor')})",
            "",
            f"- **Saltos entre switches:** {snmp.get('total_switch_hops')}",
            f"- **Puerto final localizado:** `{snmp.get('endpoint_switch') or '—'} :: {snmp.get('endpoint_port') or '—'}`",
            "",
            "| # | Switch | IP | Puerto Salida | Velocidad | VLAN | Errores RX/TX | Siguiente |",
            "|---|---|---|---|---|---|---|---|",
        ])
        for sh in snmp["hops"]:
            spd = f"{sh['egress_speed_mbps']}M" if sh.get("egress_speed_mbps") else "—"
            errs = f"{sh.get('egress_in_errors') or 0}/{sh.get('egress_out_errors') or 0}"
            nxt = f"{sh.get('next_device_name') or ''} ({sh.get('next_hop_type')})"
            lines.append(
                f"| {sh['hop_index']} | {sh.get('sys_name') or '—'} | `{sh.get('switch_ip')}` | `{sh.get('egress_port') or '—'}` | {spd} | {sh.get('vlan_id') or '—'} | {errs} | {nxt} |"
            )
        lines.append("")

    autotest = payload.get("autotest")
    if isinstance(autotest, dict) and autotest.get("steps"):
        lines.extend([
            f"## 6. Auto-Test Integral del Punto de Red (`{autotest.get('overall_status', 'N/D').upper()}`)",
            "",
            f"- **IPv4 / Gateway:** `{autotest.get('ipv4') or '—'}` / `{autotest.get('gateway_ip') or '—'}` ({autotest.get('gateway_vendor') or '—'})",
            f"- **Servidor DHCP:** `{autotest.get('dhcp_server') or 'N/D'}` · **IP Pública WAN:** `{autotest.get('public_ip') or 'N/D'}`",
            "",
            "| Prueba | Estado | Latencia | Resumen |",
            "|---|---|---|---|",
        ])
        for st in autotest["steps"]:
            ms = f"{st['latency_ms']} ms" if st.get("latency_ms") is not None else "—"
            lines.append(f"| {st.get('name')} | `{st.get('status')}` | {ms} | {st.get('summary')} |")
        lines.append("")

    port_scan = payload.get("port_scan")
    if isinstance(port_scan, dict) and port_scan.get("open_ports"):
        lines.extend([
            f"## 7. Servicios y Puertos Abiertos en `{port_scan.get('target')}` ({port_scan.get('resolved_ip')})",
            "",
            "| Puerto | Servicio | RTT | Banner / Título / TLS |",
            "|---|---|---|---|",
        ])
        for op in port_scan["open_ports"]:
            info = " · ".join(x for x in (op.get("http_title"), op.get("banner"), op.get("tls_subject")) if x) or "—"
            lines.append(f"| `{op['port']}` | {op.get('service')} | {op.get('rtt_ms')} ms | {info} |")
        lines.append("")

    return "\n".join(lines).strip() + "\n"
