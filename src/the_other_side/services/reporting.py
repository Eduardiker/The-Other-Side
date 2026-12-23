"""Generación y guardado de informes de campo en Markdown (.md) y texto plano (.txt)."""

from __future__ import annotations

import csv
import datetime
import io
from pathlib import Path
from typing import Any, Literal

from the_other_side.services.topology import (
    build_topology_model,
    render_topology_ascii,
    render_topology_mermaid,
)


def build_markdown_report(payload: dict[str, Any]) -> str:
    """Genera un informe técnico en Markdown listo para adjuntar a un ticket o incidencia."""
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines: list[str] = [
        "# Informe de Diagnóstico de Red — The Other Side",
        "",
        f"- **Fecha y hora:** {ts}",
        f"- **Equipo técnico:** {payload.get('hostname', 'N/D')} ({payload.get('os_name', 'N/D')})",
        f"- **Interfaz analizada:** `{payload.get('interface', 'N/D')}`",
        "",
    ]

    autotest = payload.get("autotest")
    if isinstance(autotest, dict) and autotest.get("steps"):
        lines.extend([
            f"## Auto-Test Integral del Punto de Red (`{str(autotest.get('overall_status', 'N/D')).upper()}`)",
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

    cable = payload.get("cable")
    if isinstance(cable, dict):
        lines.extend([
            "## Enlace Físico y Diagnóstico de Cable (TDR)",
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
        lines.extend(["## Al Otro Lado del Cable (LLDP / CDP)", ""])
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

    mac_lookups = payload.get("mac_lookups") or []
    if mac_lookups:
        lines.extend([
            "## Consultas de Fabricante MAC / OUI",
            "",
            "| MAC | Prefijo OUI | Fabricante | Fuente | Tipo probable |",
            "|---|---|---|---|---|",
        ])
        for m in mac_lookups:
            lines.append(
                f"| `{m.get('mac') or m.get('query')}` | `{m.get('oui_prefix') or '—'}` | {m.get('vendor')} | {m.get('source')} | {m.get('device_hint') or '—'} |"
            )
        lines.append("")

    arp_entries = payload.get("arp_entries") or []
    if arp_entries:
        lines.extend([
            "## Vecinos ARP Descubiertos en el Segmento",
            "",
            "| IP | MAC | Fabricante | Rol |",
            "|---|---|---|---|",
        ])
        for e in arp_entries[:80]:
            role = "Gateway" if e.get("is_gateway") else ("LAA/Privada" if e.get("is_locally_administered") else "Host")
            lines.append(f"| `{e.get('ip')}` | `{e.get('mac')}` | {e.get('vendor')} | {role} |")
        lines.append("")

    ping_summary = payload.get("ping_summary")
    if isinstance(ping_summary, dict) and ping_summary.get("sent"):
        lines.extend([
            f"## Monitor de Latencia (Ping -> `{ping_summary.get('target')}`)",
            "",
            f"- **IP resuelta:** `{ping_summary.get('resolved_ip') or '—'}`",
            f"- **Paquetes:** {ping_summary.get('sent')} enviados / {ping_summary.get('received')} recibidos ({ping_summary.get('loss_pct')}% pérdida)",
            f"- **RTT Mín / Media / Máx:** {ping_summary.get('min_ms') or '—'} / {ping_summary.get('avg_ms') or '—'} / {ping_summary.get('max_ms') or '—'} ms",
            f"- **Jitter:** {ping_summary.get('jitter_ms') if ping_summary.get('jitter_ms') is not None else '—'} ms",
            "",
        ])

    traceroute = payload.get("traceroute")
    if isinstance(traceroute, dict) and traceroute.get("hops"):
        lines.extend([
            f"## Saltos de Red y Tiempos (MTR -> `{traceroute.get('target')}`)",
            "",
            "| Salto | IP | Hostname / L2 | Pérdida | Media | Mín | Máx | Jitter |",
            "|---|---|---|---|---|---|---|---|",
        ])
        for h in traceroute["hops"]:
            avg = f"{h['avg_ms']} ms" if h.get("avg_ms") is not None else "*"
            mn = f"{h['min_ms']} ms" if h.get("min_ms") is not None else "—"
            mx = f"{h['max_ms']} ms" if h.get("max_ms") is not None else "—"
            jit = f"{h['jitter_ms']} ms" if h.get("jitter_ms") is not None else "—"
            ident = " · ".join(x for x in (h.get("hostname"), h.get("mac"), h.get("vendor")) if x) or "—"
            lines.append(f"| {h['hop']} | `{h.get('ip') or '*'}` | {ident} | {h.get('loss_pct', 0)}% | {avg} | {mn} | {mx} | {jit} |")
        lines.append("")

    snmp = payload.get("snmp_trace")
    if isinstance(snmp, dict) and snmp.get("hops"):
        lines.extend([
            f"## Traza de Saltos L2 entre Switches (MAC `{snmp.get('target_mac')}` — {snmp.get('target_vendor')})",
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

    snmp_ports = payload.get("snmp_ports")
    if isinstance(snmp_ports, dict) and snmp_ports.get("ports"):
        lines.extend([
            f"## Inspector de Puertos de Switch (`{snmp_ports.get('sys_name') or snmp_ports.get('switch_ip')}`)",
            "",
            f"- **Total puertos:** {snmp_ports.get('total_ports')} · **UP:** {snmp_ports.get('up_ports')} · **Con errores:** {snmp_ports.get('error_ports')}",
            "",
            "| Puerto | Alias | Estado | Velocidad | Errores RX/TX | Vecino |",
            "|---|---|---|---|---|---|",
        ])
        for sp in snmp_ports["ports"]:
            spd = f"{sp['speed_mbps']}M" if sp.get("speed_mbps") else "—"
            nb = f"{sp.get('neighbor_name')} ({sp.get('neighbor_port') or '—'})" if sp.get("neighbor_name") else "—"
            lines.append(
                f"| `{sp.get('name')}` | {sp.get('alias') or '—'} | {sp.get('oper_status') or '—'} | {spd} | {sp.get('in_errors', 0)}/{sp.get('out_errors', 0)} | {nb} |"
            )
        lines.append("")

    port_scan = payload.get("port_scan")
    if isinstance(port_scan, dict) and port_scan.get("open_ports"):
        lines.extend([
            f"## Servicios y Puertos Abiertos en `{port_scan.get('target')}` ({port_scan.get('resolved_ip')})",
            "",
            "| Puerto | Servicio | RTT | Banner / Título / TLS |",
            "|---|---|---|---|",
        ])
        for op in port_scan["open_ports"]:
            info = " · ".join(x for x in (op.get("http_title"), op.get("banner"), op.get("tls_subject")) if x) or "—"
            lines.append(f"| `{op['port']}` | {op.get('service')} | {op.get('rtt_ms')} ms | {info} |")
        lines.append("")

    dns_check = payload.get("dns_check")
    if isinstance(dns_check, dict) and dns_check.get("probes"):
        lines.extend([
            f"## Comparador DNS (`{dns_check.get('hostname')}`)",
            "",
            "| Servidor | Estado | Latencia | Registros A |",
            "|---|---|---|---|",
        ])
        for pr in dns_check["probes"]:
            st = "OK" if pr.get("success") else f"Error ({pr.get('error') or 'fallo'})"
            ms = f"{pr['latency_ms']} ms" if pr.get("latency_ms") is not None else "—"
            recs = ", ".join(pr.get("records") or []) or "—"
            lines.append(f"| `{pr.get('server')}` | {st} | {ms} | {recs} |")
        lines.append("")

    wol = payload.get("wol")
    if isinstance(wol, dict) and wol.get("mac"):
        lines.extend([
            "## Wake-on-LAN (Magic Packet)",
            "",
            f"- **MAC:** `{wol.get('mac')}` · **Destino:** `{wol.get('broadcast_ip')}:{wol.get('port')}`",
            f"- **Resultado:** {wol.get('message')}",
            "",
        ])

    subnet = payload.get("subnet_calc")
    if isinstance(subnet, dict) and subnet.get("cidr"):
        lines.extend([
            f"## Calculadora de Subred / CIDR (`{subnet.get('cidr')}`)",
            "",
            f"- **Red / Broadcast:** `{subnet.get('network')}` / `{subnet.get('broadcast')}`",
            f"- **Máscara / Wildcard:** `{subnet.get('netmask')}` / `{subnet.get('wildcard')}`",
            f"- **Rango útil:** `{subnet.get('first_usable')}` — `{subnet.get('last_usable')}` ({subnet.get('usable_hosts')} hosts · {subnet.get('scope')})",
            "",
        ])

    http_tls = payload.get("http_tls")
    if isinstance(http_tls, dict) and http_tls.get("url"):
        lines.extend([
            f"## Inspector HTTP / SSL-TLS (`{http_tls.get('url')}`)",
            "",
            f"- **IP / Estado:** `{http_tls.get('resolved_ip') or '—'}` · HTTP `{http_tls.get('status_code') or '—'}` ({http_tls.get('server') or '—'})",
            f"- **Tiempos:** DNS {http_tls.get('dns_ms') or '—'} ms · TCP {http_tls.get('tcp_ms') or '—'} ms · TLS {http_tls.get('tls_ms') or '—'} ms · TTFB {http_tls.get('ttfb_ms') or '—'} ms",
        ])
        if http_tls.get("cert_cn") or http_tls.get("cert_not_after"):
            lines.append(
                f"- **Certificado TLS:** CN `{http_tls.get('cert_cn') or '—'}` · Emisor `{http_tls.get('cert_issuer') or '—'}` · Expira `{http_tls.get('cert_not_after') or '—'}` ({http_tls.get('cert_days_left')} días)"
            )
        lines.append("")

    multi_ping = payload.get("multi_ping")
    if isinstance(multi_ping, list) and multi_ping:
        lines.extend([
            "## Multi-Ping Simultáneo",
            "",
            "| Destino | Enviados | Recibidos | Pérdida | Media | Último |",
            "|---|---|---|---|---|---|",
        ])
        for mp in multi_ping:
            avg = f"{mp['avg_ms']} ms" if mp.get("avg_ms") is not None else "—"
            last = f"{mp['last_ms']} ms" if mp.get("last_ms") is not None else "—"
            lines.append(f"| `{mp.get('target')}` | {mp.get('sent')} | {mp.get('received')} | {mp.get('loss_pct')}% | {avg} | {last} |")
        lines.append("")

    link_flap = payload.get("link_flap")
    if isinstance(link_flap, dict) and link_flap.get("events") is not None:
        lines.extend([
            f"## Monitor de Cable / Link-Flap (`{link_flap.get('interface')}`)",
            "",
            f"- **Duración:** {link_flap.get('duration_sec')} s · **Flaps (caídas):** {link_flap.get('flaps')} · **Nuevos errores RX/TX:** +{link_flap.get('delta_rx_errors', 0)}/+{link_flap.get('delta_tx_errors', 0)}",
            "",
        ])
        for ev in link_flap.get("events") or []:
            lines.append(f"- {ev}")
        lines.append("")

    sec_host = payload.get("security_host_audit")
    if isinstance(sec_host, dict) and sec_host.get("target"):
        cnt = sec_host.get("counts") or {}
        lines.extend([
            f"## Auditoría de Exposición — `{sec_host.get('target')}` ({sec_host.get('resolved_ip') or 'N/D'})",
            "",
            f"- **Riesgo global:** `{sec_host.get('overall_risk', 'N/D')}` (Puntuación: {sec_host.get('risk_score', 0)}/100)",
            f"- **Resumen:** Críticos `{cnt.get('CRITICO', 0)}` · Altos `{cnt.get('ALTO', 0)}` · Medios `{cnt.get('MEDIO', 0)}` · Bajos `{cnt.get('BAJO', 0)}` · Info `{cnt.get('INFO', 0)}`",
            "",
        ])
        sec_findings = sec_host.get("findings") or []
        if sec_findings:
            lines.extend([
                "| Puerto | Servicio | Severidad | Evidencia | Recomendación defensiva |",
                "|---|---|---|---|---|",
            ])
            for f in sec_findings:
                ev = (f.get("evidence") or "—").replace("|", "/")
                rem = (f.get("remediation") or "—").replace("|", "/")
                lines.append(
                    f"| `{f.get('port')}/{str(f.get('protocol', 'TCP')).lower()}` | {f.get('service')} | **{f.get('severity')}** | {ev} | {rem} |"
                )
            lines.append("")
        else:
            lines.append("- No se detectaron puertos de riesgo ni comunidades SNMP por defecto.")
            lines.append("")

    sec_lan = payload.get("security_lan_audit")
    if isinstance(sec_lan, dict) and sec_lan.get("scope"):
        cnt = sec_lan.get("counts") or {}
        lines.extend([
            f"## Auditoría de Exposición en Red Local (`{sec_lan.get('scope')}`)",
            "",
            f"- **Equipos analizados:** {sec_lan.get('hosts_checked', 0)} · **Equipos con hallazgos:** {sec_lan.get('hosts_with_findings', 0)}",
            f"- **Hallazgos totales:** Críticos `{cnt.get('CRITICO', 0)}` · Altos `{cnt.get('ALTO', 0)}` · Medios `{cnt.get('MEDIO', 0)}` · Bajos `{cnt.get('BAJO', 0)}`",
            "",
        ])
        hosts_list = sec_lan.get("hosts") or []
        if hosts_list:
            lines.extend([
                "| IP | Riesgo | Score | Fabricante / MAC | Servicios detectados |",
                "|---|---|---|---|---|",
            ])
            for h in hosts_list:
                svcs = ", ".join(
                    f"{f.get('service')}({f.get('port')}/{str(f.get('protocol', 'tcp')).lower()})"
                    for f in (h.get("findings") or [])[:6]
                )
                ident = " · ".join(x for x in (h.get("vendor"), h.get("mac")) if x) or "—"
                lines.append(
                    f"| `{h.get('resolved_ip') or h.get('target')}` | **{h.get('overall_risk')}** | {h.get('risk_score')}/100 | {ident} | {svcs} |"
                )
            lines.append("")
        else:
            lines.append("- Ningún equipo analizado expuso servicios de riesgo.")
            lines.append("")

    sec_snmp = payload.get("security_snmp_audit")
    if isinstance(sec_snmp, dict) and sec_snmp.get("checked_count") is not None:
        lines.extend([
            "## Comprobación de Comunidades SNMP por Defecto (`public` / `private`)",
            "",
            f"- **Equipos comprobados:** {sec_snmp.get('checked_count', 0)} · **Vulnerables:** {sec_snmp.get('vulnerable_count', 0)}",
            "",
        ])
        hits = sec_snmp.get("hits") or []
        if hits:
            lines.extend([
                "| Equipo | Comunidad | Severidad | sysName / Descripción | Recomendación |",
                "|---|---|---|---|---|",
            ])
            for hit in hits:
                ident = " · ".join(x for x in (hit.get("sys_name"), hit.get("sys_descr")) if x) or "—"
                ident = ident.replace("|", "/")[:90]
                lines.append(
                    f"| `{hit.get('host')}` | `{hit.get('community')}` | **{hit.get('severity')}** | {ident} | {hit.get('remediation')} |"
                )
            lines.append("")
        else:
            lines.append("- Ningún equipo respondió a las comunidades SNMP por defecto (`public`/`private`).")
            lines.append("")

    path_mtu = payload.get("path_mtu")
    if isinstance(path_mtu, dict) and path_mtu.get("target"):
        lines.extend([
            f"## Descubrimiento Path-MTU (`{path_mtu.get('target')}` — {path_mtu.get('resolved_ip') or 'N/D'})",
            "",
            f"- **Path-MTU máximo sin fragmentar:** `{path_mtu.get('path_mtu') or 'N/D'} bytes` (Payload máx.: `{path_mtu.get('max_payload') or '—'} B` · TCP MSS recomendado: `{path_mtu.get('recommended_mss') or '—'} B`)",
            f"- **Diagnóstico:** {path_mtu.get('diagnosis') or '—'}",
            "",
        ])

    wifi_scan = payload.get("wifi_scan")
    if isinstance(wifi_scan, dict) and wifi_scan.get("networks") is not None:
        wsum = wifi_scan.get("summary") or {}
        lines.extend([
            "## Analizador Wi-Fi (Canales, Señal y Seguridad)",
            "",
            f"- **APs detectados:** {wsum.get('total_aps', 0)} ({wsum.get('unique_ssids', 0)} SSIDs) · **Canal más saturado:** `{wsum.get('busiest_channel') or '—'}` · **Canal 2.4 GHz recomendado:** `{wsum.get('recommended_24_channel') or '—'}` · **Redes inseguras/legacy:** `{wsum.get('insecure_count', 0)}`",
            "",
        ])
        wnets = wifi_scan.get("networks") or []
        if wnets:
            lines.extend([
                "| SSID | BSSID | Fabricante | Banda / Canal | Señal | Seguridad |",
                "|---|---|---|---|---|---|",
            ])
            for w in wnets[:40]:
                ssid = str(w.get("ssid") or "<Oculta>").replace("|", "/")
                mark = " *(conectada)*" if w.get("in_use") else ""
                lines.append(
                    f"| {ssid}{mark} | `{w.get('bssid')}` | {w.get('vendor') or '—'} | {w.get('band')} / ch{w.get('channel') or '—'} | {w.get('signal_dbm')} dBm ({w.get('signal_pct')}%) | `{w.get('security_level')}` {w.get('security')} |"
                )
            lines.append("")

    mass = payload.get("mass_profile")
    if isinstance(mass, dict) and mass.get("hosts") is not None:
        rc = mass.get("risk_counts") or {}
        lines.extend([
            f"## Perfilado Masivo de IPs 360° (`{mass.get('scope')}`)",
            "",
            f"- **IPs objetivo:** {mass.get('total_targets', 0)} · **Activas:** {mass.get('alive_count', 0)} · **Tiempo:** {mass.get('duration_ms', 0)} ms",
            f"- **Riesgo:** Críticos `{rc.get('CRITICO', 0)}` · Altos `{rc.get('ALTO', 0)}` · Medios `{rc.get('MEDIO', 0)}` · OK `{rc.get('OK', 0)}`",
            "",
        ])
        mhosts = mass.get("hosts") or []
        if mhosts:
            lines.extend([
                "| IP | RTT | Nombre | Tipo | MAC / Fabricante | Puertos abiertos | Detalles | Riesgo |",
                "|---|---|---|---|---|---|---|---|",
            ])
            for h in mhosts:
                rtt = f"{h['rtt_ms']} ms" if h.get("rtt_ms") is not None else ("OFF" if not h.get("alive") else "—")
                name = (h.get("name") or "—").replace("|", "/")
                ident = " · ".join(x for x in (h.get("mac"), h.get("vendor")) if x) or "—"
                ident = ident.replace("|", "/")
                ports_s = ", ".join(f"{p['port']}({p['service']})" for p in (h.get("open_ports") or [])[:8]) or "—"
                hl = " · ".join(h.get("highlights") or []).replace("|", "/") or "—"
                risk = h.get("risk") or ("OFFLINE" if not h.get("alive") else "OK")
                lines.append(
                    f"| `{h.get('ip')}` | {rtt} | {name} | {h.get('device_type') or '—'} | {ident} | {ports_s} | {hl} | **{risk}** |"
                )
            lines.append("")
        for sn in mass.get("hardening_snippets") or []:
            lines.extend([
                f"### {sn.get('title')}",
                f"- **Equipos afectados:** `{sn.get('targets')}`",
                "```",
                str(sn.get("commands") or ""),
                "```",
                "",
            ])

    topo = payload.get("topology")
    if isinstance(topo, dict) and topo.get("mermaid"):
        lines.extend([
            "## Mapa de Topología de Red",
            "",
            "```mermaid",
            str(topo["mermaid"]).strip(),
            "```",
            "",
        ])
    else:
        auto_model = build_topology_model(payload)
        if auto_model.get("has_rich_data"):
            lines.extend([
                "## Mapa de Topología de Red (Auto-generado)",
                "",
                "```mermaid",
                render_topology_mermaid(auto_model),
                "```",
                "",
            ])

    return "\n".join(lines).strip() + "\n"


def build_text_report(payload: dict[str, Any]) -> str:
    """Genera un informe limpio en texto plano (.txt) ideal para Bloc de Notas / CMD / logs."""
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sep = "=" * 76
    sub = "-" * 76
    lines: list[str] = [
        sep,
        "  THE OTHER SIDE - INFORME DE DIAGNOSTICO DE RED",
        sep,
        f"  Fecha y hora : {ts}",
        f"  Equipo       : {payload.get('hostname', 'N/D')} ({payload.get('os_name', 'N/D')})",
        f"  Interfaz     : {payload.get('interface', 'N/D')}",
        sep,
        "",
    ]

    autotest = payload.get("autotest")
    if isinstance(autotest, dict) and autotest.get("steps"):
        lines.append(f"[AUTO-TEST INTEGRAL] Estado global: {str(autotest.get('overall_status', 'N/D')).upper()}")
        lines.append(sub)
        lines.append(f"  IPv4 / Gateway : {autotest.get('ipv4') or '-'} / {autotest.get('gateway_ip') or '-'}")
        lines.append(f"  DHCP / WAN     : {autotest.get('dhcp_server') or 'N/D'} / {autotest.get('public_ip') or 'N/D'}")
        for st in autotest["steps"]:
            ms = f" ({st['latency_ms']} ms)" if st.get("latency_ms") is not None else ""
            lines.append(f"  [{str(st.get('status', '')).upper():4s}] {st.get('name')}{ms}: {st.get('summary')}")
        lines.append("")

    cable = payload.get("cable")
    if isinstance(cable, dict):
        lines.append("[ENLACE FISICO Y DIAGNOSTICO DE CABLE (TDR)]")
        lines.append(sub)
        lines.append(f"  Estado global  : {cable.get('overall_status', 'unknown')}")
        lines.append(f"  Enlace         : {'UP' if cable.get('link_detected') else 'DOWN'} | {cable.get('speed_mbps', 0)} Mbps | {cable.get('duplex', 'unknown')}")
        lines.append(f"  Errores RX/TX  : {cable.get('rx_errors', 0)} / {cable.get('tx_errors', 0)} | TDR HW: {'Si' if cable.get('tdr_supported') else 'No'}")
        for p in cable.get("pairs") or []:
            dist = f" (~{p['fault_length_m']:.1f} m)" if p.get("fault_length_m") is not None else ""
            lines.append(f"    - {p.get('pair'):18s} [Pines {p.get('pins')}]: {p.get('status_label')}{dist}")
        for f in cable.get("findings") or []:
            lines.append(f"  * {f}")
        lines.append("")

    neighbors = payload.get("neighbors") or []
    if neighbors:
        lines.append("[AL OTRO LADO DEL CABLE (LLDP / CDP)]")
        lines.append(sub)
        for nb in neighbors:
            lines.append(f"  [{nb.get('protocol')}] {nb.get('system_name') or nb.get('source_mac')}")
            lines.append(f"    Puerto remoto : {nb.get('port_id') or 'N/D'} ({nb.get('port_description') or '-'})")
            lines.append(f"    MAC / Fabr.   : {nb.get('source_mac')} ({nb.get('source_vendor') or 'Desconocido'})")
            lines.append(f"    IP gestion    : {', '.join(nb.get('management_ips') or ['-'])}")
            lines.append(f"    VLAN / Voz    : {nb.get('vlan_id') or '-'} / {nb.get('voice_vlan_id') or '-'}")
            if nb.get("platform"):
                lines.append(f"    Plataforma    : {nb['platform']}")
            if nb.get("poe_info"):
                lines.append(f"    PoE           : {nb['poe_info']}")
        lines.append("")

    mac_lookups = payload.get("mac_lookups") or []
    if mac_lookups:
        lines.append("[CONSULTAS MAC / OUI]")
        lines.append(sub)
        for m in mac_lookups:
            hint = f" [{m['device_hint']}]" if m.get("device_hint") else ""
            lines.append(f"  {str(m.get('mac') or m.get('query')):18s} | {m.get('vendor')} ({m.get('source')}){hint}")
        lines.append("")

    arp_entries = payload.get("arp_entries") or []
    if arp_entries:
        lines.append(f"[VECINOS ARP DESCUBIERTOS ({len(arp_entries)})]")
        lines.append(sub)
        for e in arp_entries[:80]:
            gw = " [GW]" if e.get("is_gateway") else ""
            lines.append(f"  {str(e.get('ip')):16s} | {str(e.get('mac')):18s} | {e.get('vendor')}{gw}")
        lines.append("")

    ping_summary = payload.get("ping_summary")
    if isinstance(ping_summary, dict) and ping_summary.get("sent"):
        lines.append(f"[MONITOR PING -> {ping_summary.get('target')}]")
        lines.append(sub)
        lines.append(
            f"  Enviados: {ping_summary.get('sent')} | Recibidos: {ping_summary.get('received')} | Perdida: {ping_summary.get('loss_pct')}%"
        )
        lines.append(
            f"  RTT Min/Med/Max: {ping_summary.get('min_ms') or '-'}/{ping_summary.get('avg_ms') or '-'}/{ping_summary.get('max_ms') or '-'} ms | Jitter: {ping_summary.get('jitter_ms') if ping_summary.get('jitter_ms') is not None else '-'} ms"
        )
        lines.append("")

    traceroute = payload.get("traceroute")
    if isinstance(traceroute, dict) and traceroute.get("hops"):
        lines.append(f"[TRACEROUTE / MTR -> {traceroute.get('target')} ({traceroute.get('resolved_ip')})]")
        lines.append(sub)
        for h in traceroute["hops"]:
            avg = f"{h['avg_ms']} ms" if h.get("avg_ms") is not None else "*"
            jit = f"{h['jitter_ms']} ms" if h.get("jitter_ms") is not None else "-"
            ident = " ".join(x for x in (h.get("hostname"), h.get("mac"), h.get("vendor")) if x)
            lines.append(f"  #{h['hop']:2d}  {str(h.get('ip') or '* * *'):16s}  Perd:{h.get('loss_pct', 0):5.1f}%  Med:{avg:10s}  Jit:{jit:8s}  {ident}")
        lines.append("")

    snmp = payload.get("snmp_trace")
    if isinstance(snmp, dict) and snmp.get("hops"):
        lines.append(f"[TRAZA SALTOS L2 SNMP -> MAC {snmp.get('target_mac')} ({snmp.get('target_vendor')})]")
        lines.append(sub)
        lines.append(f"  Saltos: {snmp.get('total_switch_hops')} | Puerto final: {snmp.get('endpoint_switch') or '-'} :: {snmp.get('endpoint_port') or '-'}")
        for sh in snmp["hops"]:
            spd = f"{sh['egress_speed_mbps']}M" if sh.get("egress_speed_mbps") else "-"
            errs = f"{sh.get('egress_in_errors') or 0}/{sh.get('egress_out_errors') or 0}"
            lines.append(
                f"  #{sh['hop_index']} {str(sh.get('sys_name') or sh.get('switch_ip')):20s} ({sh.get('switch_ip')}) -> {sh.get('egress_port') or '-'} [{spd}, VLAN {sh.get('vlan_id') or '-'}, Err {errs}] => {sh.get('next_hop_type')}"
            )
        lines.append("")

    snmp_ports = payload.get("snmp_ports")
    if isinstance(snmp_ports, dict) and snmp_ports.get("ports"):
        lines.append(f"[PUERTOS SWITCH SNMP -> {snmp_ports.get('sys_name') or snmp_ports.get('switch_ip')}]")
        lines.append(sub)
        for sp in snmp_ports["ports"]:
            spd = f"{sp['speed_mbps']}M" if sp.get("speed_mbps") else "-"
            nb = f" -> {sp.get('neighbor_name')} ({sp.get('neighbor_port') or '-'})" if sp.get("neighbor_name") else ""
            lines.append(
                f"  {str(sp.get('name')):14s} | {str(sp.get('oper_status') or '-'):6s} | {spd:7s} | Err {sp.get('in_errors', 0)}/{sp.get('out_errors', 0)} | {sp.get('alias') or '-'}{nb}"
            )
        lines.append("")

    port_scan = payload.get("port_scan")
    if isinstance(port_scan, dict) and port_scan.get("open_ports"):
        lines.append(f"[PUERTOS TCP ABIERTOS -> {port_scan.get('target')} ({port_scan.get('resolved_ip')})]")
        lines.append(sub)
        for op in port_scan["open_ports"]:
            info = " | ".join(x for x in (op.get("http_title"), op.get("banner"), op.get("tls_subject")) if x)
            lines.append(f"  {op['port']:5d}/tcp  {str(op.get('service')):20s}  {op.get('rtt_ms')} ms  {info}")
        lines.append("")

    dns_check = payload.get("dns_check")
    if isinstance(dns_check, dict) and dns_check.get("probes"):
        lines.append(f"[COMPARADOR DNS -> {dns_check.get('hostname')}]")
        lines.append(sub)
        for pr in dns_check["probes"]:
            st = "OK" if pr.get("success") else f"ERR ({pr.get('error') or 'fallo'})"
            ms = f"{pr['latency_ms']} ms" if pr.get("latency_ms") is not None else "-"
            recs = ", ".join(pr.get("records") or []) or "-"
            lines.append(f"  {str(pr.get('server')):16s} | {st:10s} | {ms:10s} | {recs}")
        lines.append("")

    wol = payload.get("wol")
    if isinstance(wol, dict) and wol.get("mac"):
        lines.append("[WAKE-ON-LAN]")
        lines.append(sub)
        lines.append(f"  {wol.get('message')}")
        lines.append("")

    subnet = payload.get("subnet_calc")
    if isinstance(subnet, dict) and subnet.get("cidr"):
        lines.append(f"[CALCULADORA CIDR -> {subnet.get('cidr')}]")
        lines.append(sub)
        lines.append(f"  Red / Broadcast : {subnet.get('network')} / {subnet.get('broadcast')}")
        lines.append(f"  Mascara / Wildc : {subnet.get('netmask')} / {subnet.get('wildcard')}")
        lines.append(f"  Rango util      : {subnet.get('first_usable')} - {subnet.get('last_usable')} ({subnet.get('usable_hosts')} hosts)")
        lines.append("")

    http_tls = payload.get("http_tls")
    if isinstance(http_tls, dict) and http_tls.get("url"):
        lines.append(f"[INSPECTOR HTTP/SSL -> {http_tls.get('url')}]")
        lines.append(sub)
        lines.append(f"  IP / HTTP : {http_tls.get('resolved_ip') or '-'} | HTTP {http_tls.get('status_code') or '-'} | Server: {http_tls.get('server') or '-'}")
        lines.append(f"  Tiempos   : DNS {http_tls.get('dns_ms') or '-'}ms | TCP {http_tls.get('tcp_ms') or '-'}ms | TLS {http_tls.get('tls_ms') or '-'}ms | TTFB {http_tls.get('ttfb_ms') or '-'}ms")
        if http_tls.get("cert_cn") or http_tls.get("cert_not_after"):
            lines.append(f"  Cert TLS  : CN={http_tls.get('cert_cn') or '-'} | Emisor={http_tls.get('cert_issuer') or '-'} | Expira={http_tls.get('cert_not_after') or '-'} ({http_tls.get('cert_days_left')} dias)")
        lines.append("")

    multi_ping = payload.get("multi_ping")
    if isinstance(multi_ping, list) and multi_ping:
        lines.append("[MULTI-PING SIMULTANEO]")
        lines.append(sub)
        for mp in multi_ping:
            avg = f"{mp['avg_ms']} ms" if mp.get("avg_ms") is not None else "-"
            lines.append(f"  {str(mp.get('target')):18s} | Env:{mp.get('sent')} Rec:{mp.get('received')} Perd:{mp.get('loss_pct')}% | Med:{avg}")
        lines.append("")

    link_flap = payload.get("link_flap")
    if isinstance(link_flap, dict) and link_flap.get("events") is not None:
        lines.append(f"[MONITOR CABLE / LINK-FLAP -> {link_flap.get('interface')}]")
        lines.append(sub)
        lines.append(f"  Duracion: {link_flap.get('duration_sec')}s | Flaps: {link_flap.get('flaps')} | Nuevos Err RX/TX: +{link_flap.get('delta_rx_errors', 0)}/+{link_flap.get('delta_tx_errors', 0)}")
        for ev in link_flap.get("events") or []:
            lines.append(f"  * {ev}")
        lines.append("")

    sec_host = payload.get("security_host_audit")
    if isinstance(sec_host, dict) and sec_host.get("target"):
        cnt = sec_host.get("counts") or {}
        lines.append(f"[AUDITORIA DE EXPOSICION -> {sec_host.get('target')} ({sec_host.get('resolved_ip') or 'N/D'})]")
        lines.append(sub)
        lines.append(
            f"  Riesgo: {sec_host.get('overall_risk', 'N/D')} ({sec_host.get('risk_score', 0)}/100) | "
            f"CRIT:{cnt.get('CRITICO', 0)} ALT:{cnt.get('ALTO', 0)} MED:{cnt.get('MEDIO', 0)} BAJ:{cnt.get('BAJO', 0)} INF:{cnt.get('INFO', 0)}"
        )
        sec_findings = sec_host.get("findings") or []
        if sec_findings:
            for f in sec_findings:
                proto = str(f.get("protocol", "TCP")).lower()
                ev = f" | Evidencia: {f['evidence']}" if f.get("evidence") else ""
                lines.append(f"  [{str(f.get('severity')):7s}] {f.get('port'):5d}/{proto:3s}  {str(f.get('service')):22s}{ev}")
                lines.append(f"            -> {f.get('remediation')}")
        else:
            lines.append("  Sin hallazgos de exposicion ni SNMP por defecto.")
        lines.append("")

    sec_lan = payload.get("security_lan_audit")
    if isinstance(sec_lan, dict) and sec_lan.get("scope"):
        cnt = sec_lan.get("counts") or {}
        lines.append(f"[AUDITORIA DE EXPOSICION LAN -> {sec_lan.get('scope')}]")
        lines.append(sub)
        lines.append(
            f"  Analizados: {sec_lan.get('hosts_checked', 0)} | Con hallazgos: {sec_lan.get('hosts_with_findings', 0)} | "
            f"CRIT:{cnt.get('CRITICO', 0)} ALT:{cnt.get('ALTO', 0)} MED:{cnt.get('MEDIO', 0)}"
        )
        hosts_list = sec_lan.get("hosts") or []
        if hosts_list:
            for h in hosts_list:
                svcs = ", ".join(
                    f"{f.get('service')}({f.get('port')}/{str(f.get('protocol', 'tcp')).lower()})"
                    for f in (h.get("findings") or [])[:6]
                )
                vendor = f" [{h['vendor']}]" if h.get("vendor") else ""
                lines.append(
                    f"  [{str(h.get('overall_risk')):7s}] {str(h.get('resolved_ip') or h.get('target')):16s} ({h.get('risk_score'):3d}/100){vendor} -> {svcs}"
                )
        else:
            lines.append("  Ningun equipo analizado expuso servicios de riesgo.")
        lines.append("")

    sec_snmp = payload.get("security_snmp_audit")
    if isinstance(sec_snmp, dict) and sec_snmp.get("checked_count") is not None:
        lines.append("[COMPROBACION SNMP POR DEFECTO (public / private)]")
        lines.append(sub)
        lines.append(f"  Comprobados: {sec_snmp.get('checked_count', 0)} | Vulnerables: {sec_snmp.get('vulnerable_count', 0)}")
        hits = sec_snmp.get("hits") or []
        if hits:
            for hit in hits:
                ident = " - ".join(x for x in (hit.get("sys_name"), hit.get("sys_descr")) if x) or "-"
                lines.append(f"  [{str(hit.get('severity')):7s}] {str(hit.get('host')):16s} | comunidad='{hit.get('community')}' | {ident[:70]}")
                lines.append(f"            -> {hit.get('remediation')}")
        else:
            lines.append("  Ningun equipo respondio a 'public' ni 'private'.")
        lines.append("")

    path_mtu = payload.get("path_mtu")
    if isinstance(path_mtu, dict) and path_mtu.get("target"):
        lines.append(f"[DESCUBRIMIENTO PATH-MTU -> {path_mtu.get('target')} ({path_mtu.get('resolved_ip') or 'N/D'})]")
        lines.append(sub)
        lines.append(
            f"  Path-MTU: {path_mtu.get('path_mtu') or 'N/D'} B | Payload max: {path_mtu.get('max_payload') or '-'} B | MSS rec.: {path_mtu.get('recommended_mss') or '-'} B"
        )
        lines.append(f"  Diagnostico: {path_mtu.get('diagnosis') or '-'}")
        lines.append("")

    wifi_scan = payload.get("wifi_scan")
    if isinstance(wifi_scan, dict) and wifi_scan.get("networks") is not None:
        wsum = wifi_scan.get("summary") or {}
        lines.append("[ANALIZADOR WI-FI]")
        lines.append(sub)
        lines.append(
            f"  APs: {wsum.get('total_aps', 0)} ({wsum.get('unique_ssids', 0)} SSIDs) | Mas saturado: {wsum.get('busiest_channel') or '-'} | Rec. 2.4G: ch{wsum.get('recommended_24_channel') or '-'}"
        )
        for w in (wifi_scan.get("networks") or [])[:40]:
            mark = "*" if w.get("in_use") else " "
            lines.append(
                f"  {mark} {str(w.get('ssid') or '<Oculta>')[:20]:20s} | {str(w.get('bssid')):17s} | ch{str(w.get('channel') or '-'):>3s} ({w.get('band'):7s}) | {w.get('signal_dbm'):>4} dBm | {w.get('security_level')} {w.get('security')}"
            )
        lines.append("")

    mass = payload.get("mass_profile")
    if isinstance(mass, dict) and mass.get("hosts") is not None:
        rc = mass.get("risk_counts") or {}
        lines.append(f"[PERFILADO MASIVO DE IPs 360 -> {mass.get('scope')}]")
        lines.append(sub)
        lines.append(
            f"  Objetivos: {mass.get('total_targets', 0)} | Activos: {mass.get('alive_count', 0)} | "
            f"CRIT:{rc.get('CRITICO', 0)} ALT:{rc.get('ALTO', 0)} MED:{rc.get('MEDIO', 0)} OK:{rc.get('OK', 0)}"
        )
        for h in mass.get("hosts") or []:
            rtt = f"{h['rtt_ms']}ms" if h.get("rtt_ms") is not None else ("OFF" if not h.get("alive") else "-")
            ports_s = ",".join(str(p["port"]) for p in (h.get("open_ports") or [])[:10]) or "-"
            name_s = h.get("name") or "-"
            vendor_s = h.get("vendor") or "-"
            lines.append(
                f"  {str(h.get('ip')):15s} | {str(h.get('risk') or 'OK'):7s} | {rtt:7s} | {str(h.get('device_type') or '-')[:18]:18s} | {name_s[:18]:18s} | {vendor_s[:22]:22s} | TCP:{ports_s}"
            )
            if h.get("highlights"):
                lines.append(f"                  -> {' | '.join(h['highlights'])}")
        for sn in mass.get("hardening_snippets") or []:
            lines.append(f"  * {sn.get('title')} ({sn.get('targets')}):")
            for cmd_line in str(sn.get("commands") or "").splitlines():
                lines.append(f"      {cmd_line}")
        lines.append("")

    topo = payload.get("topology")
    if isinstance(topo, dict) and topo.get("ascii"):
        lines.append("[MAPA DE TOPOLOGIA DE RED]")
        lines.append(sub)
        for tline in str(topo["ascii"]).splitlines():
            lines.append(f"  {tline}")
        lines.append("")
    else:
        auto_model = build_topology_model(payload)
        if auto_model.get("has_rich_data"):
            lines.append("[MAPA DE TOPOLOGIA DE RED]")
            lines.append(sub)
            for tline in render_topology_ascii(auto_model).splitlines():
                lines.append(f"  {tline}")
            lines.append("")

    return "\n".join(lines).strip() + "\n"


def build_mass_profile_csv(mass_profile: dict[str, Any], delimiter: str = ";") -> str:
    """Genera un CSV compatible con Microsoft Excel (delimitador ';') con el inventario completo de IPs."""
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=delimiter, lineterminator="\n")
    writer.writerow(
        [
            "IP",
            "Estado",
            "RTT_ms",
            "TTL",
            "SO_Estimado",
            "Nombre",
            "DNS_PTR",
            "NetBIOS",
            "Dominio",
            "Tipo_Dispositivo",
            "MAC",
            "Fabricante",
            "SNMP_Comunidad",
            "SNMP_sysDescr",
            "Puertos_Abiertos",
            "Detalles_Banners",
            "Riesgo",
            "Score",
        ]
    )
    for h in mass_profile.get("hosts") or []:
        ports_str = ", ".join(f"{p['port']}/{p['service']}" for p in (h.get("open_ports") or []))
        writer.writerow(
            [
                h.get("ip") or "",
                "ONLINE" if h.get("alive") else "OFFLINE",
                h.get("rtt_ms") if h.get("rtt_ms") is not None else "",
                h.get("ttl") if h.get("ttl") is not None else "",
                h.get("os_guess") or "",
                h.get("name") or "",
                h.get("ptr") or "",
                h.get("netbios_name") or "",
                h.get("netbios_domain") or "",
                h.get("device_type") or "",
                h.get("mac") or "",
                h.get("vendor") or "",
                h.get("snmp_community") or "",
                h.get("snmp_sys_descr") or "",
                ports_str,
                " | ".join(h.get("highlights") or []),
                h.get("risk") or "",
                h.get("risk_score") if h.get("risk_score") is not None else 0,
            ]
        )
    return buf.getvalue()


def save_mass_profile_csv(
    mass_profile: dict[str, Any],
    output_path: str | Path | None = None,
    prefix: str = "inventario-ips",
) -> Path:
    """Guarda el inventario masivo en .csv con BOM UTF-8 (abre directo en Excel con tildes intactas)."""
    content = build_mass_profile_csv(mass_profile)
    if output_path:
        path = Path(output_path).expanduser()
        if path.is_dir():
            stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            path = path / f"{prefix}-{stamp}.csv"
        elif path.suffix.lower() != ".csv":
            path = path.with_suffix(".csv")
    else:
        stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        path = Path.cwd() / f"{prefix}-{stamp}.csv"

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8-sig")
    return path.resolve()


def save_report_file(
    payload: dict[str, Any],
    fmt: Literal["md", "txt"] = "md",
    output_path: str | Path | None = None,
    prefix: str = "the-other-side",
) -> Path:
    """Guarda el informe en formato Markdown (.md) o texto plano (.txt) y devuelve la ruta generada."""
    ext = "txt" if fmt.lower() == "txt" else "md"
    content = build_text_report(payload) if ext == "txt" else build_markdown_report(payload)

    if output_path:
        path = Path(output_path).expanduser()
        if path.is_dir():
            stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            path = path / f"{prefix}-{stamp}.{ext}"
        elif path.suffix.lower() not in (".md", ".txt"):
            path = path.with_suffix(f".{ext}")
    else:
        stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        path = Path.cwd() / f"{prefix}-{stamp}.{ext}"

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path.resolve()
