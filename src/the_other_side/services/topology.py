"""Generador de mapa de topología de red en ASCII (terminal/.txt) y Mermaid (informes .md)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any


def _clean_mermaid_label(text: str) -> str:
    """Escapa comillas y caracteres problemáticos para etiquetas entrecomilladas de Mermaid."""
    cleaned = re.sub(r'["<>`]', "'", str(text or ""))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _format_speed_short(mbps: int | None) -> str:
    if not mbps or mbps <= 0:
        return ""
    if mbps >= 1000:
        g = mbps / 1000.0
        return f"{int(g)}G" if g.is_integer() else f"{g:.1f}G"
    return f"{mbps}M"


def build_topology_model(
    payload: dict[str, Any],
    nic_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construye un modelo unificado de topología a partir de los resultados de la sesión."""
    hostname = payload.get("hostname") or "Equipo-Local"
    iface = payload.get("interface") or (nic_meta.get("name") if nic_meta else "N/D")

    autotest = payload.get("autotest") if isinstance(payload.get("autotest"), dict) else {}
    cable = payload.get("cable") if isinstance(payload.get("cable"), dict) else {}

    local_ip = (
        (nic_meta.get("ipv4") if nic_meta else None)
        or autotest.get("ipv4")
        or None
    )
    local_mac = nic_meta.get("mac") if nic_meta else None
    local_speed = (
        (nic_meta.get("speed_mbps") if nic_meta else None)
        or cable.get("speed_mbps")
        or None
    )

    # Mapa de riesgos de ciberseguridad por IP (si el usuario ejecutó [S] Ciber)
    risk_by_ip: dict[str, str] = {}
    sec_host = payload.get("security_host_audit")
    if isinstance(sec_host, dict) and sec_host.get("resolved_ip") and sec_host.get("overall_risk") not in (None, "LIMPIO", "INFO", "ERROR"):
        risk_by_ip[str(sec_host["resolved_ip"])] = str(sec_host["overall_risk"])
    sec_lan = payload.get("security_lan_audit")
    if isinstance(sec_lan, dict):
        for h in sec_lan.get("hosts") or []:
            ip = h.get("resolved_ip") or h.get("target")
            if ip and h.get("overall_risk") not in (None, "LIMPIO", "INFO", "ERROR"):
                risk_by_ip[str(ip)] = str(h["overall_risk"])
    mass_prof = payload.get("mass_profile")
    if isinstance(mass_prof, dict):
        for h in mass_prof.get("hosts") or []:
            ip = h.get("ip")
            if ip and h.get("risk") not in (None, "OK", "LIMPIO", "INFO", "ERROR"):
                risk_by_ip.setdefault(str(ip), str(h["risk"]))

    # 1. Vecinos directos LLDP / CDP
    direct_switches: list[dict[str, Any]] = []
    for nb in payload.get("neighbors") or []:
        if not isinstance(nb, dict):
            continue
        direct_switches.append(
            {
                "protocol": nb.get("protocol") or "LLDP",
                "name": nb.get("system_name") or nb.get("source_mac") or "Switch",
                "port": nb.get("port_id") or "—",
                "vlan": nb.get("vlan_id"),
                "voice_vlan": nb.get("voice_vlan_id"),
                "poe": nb.get("poe_info"),
                "mgmt_ip": (nb.get("management_ips") or [None])[0],
                "vendor": nb.get("source_vendor") or "",
            }
        )

    # 2. Gateway L3
    gw_ip = (nic_meta.get("gateway") if nic_meta else None) or autotest.get("gateway_ip")
    gw_mac = autotest.get("gateway_mac")
    gw_vendor = autotest.get("gateway_vendor")
    arp_hosts: list[dict[str, Any]] = []
    seen_lan_ips: set[str] = set()
    for entry in payload.get("arp_entries") or []:
        if not isinstance(entry, dict) or not entry.get("ip"):
            continue
        if entry.get("is_gateway") or (gw_ip and entry.get("ip") == gw_ip):
            gw_ip = gw_ip or entry.get("ip")
            gw_mac = gw_mac or entry.get("mac")
            gw_vendor = gw_vendor or entry.get("vendor")
            continue
        ip_s = str(entry["ip"])
        seen_lan_ips.add(ip_s)
        arp_hosts.append(
            {
                "ip": ip_s,
                "mac": entry.get("mac") or "",
                "vendor": entry.get("vendor") or "Desconocido",
                "risk": risk_by_ip.get(ip_s),
            }
        )

    if isinstance(mass_prof, dict):
        for h in mass_prof.get("hosts") or []:
            ip_s = str(h.get("ip") or "")
            if not ip_s or not h.get("alive") or ip_s in seen_lan_ips or ip_s == gw_ip:
                continue
            seen_lan_ips.add(ip_s)
            arp_hosts.append(
                {
                    "ip": ip_s,
                    "mac": h.get("mac") or "",
                    "vendor": h.get("vendor") or h.get("device_type") or "Host LAN",
                    "risk": risk_by_ip.get(ip_s),
                }
            )

    gateway = (
        {
            "ip": gw_ip,
            "mac": gw_mac,
            "vendor": gw_vendor or "",
            "risk": risk_by_ip.get(str(gw_ip)),
        }
        if gw_ip
        else None
    )

    # 3. Traza L2 entre switches (SNMP)
    snmp_hops: list[dict[str, Any]] = []
    snmp_target: dict[str, Any] | None = None
    snmp_trace = payload.get("snmp_trace")
    if isinstance(snmp_trace, dict) and snmp_trace.get("hops"):
        for sh in snmp_trace["hops"]:
            snmp_hops.append(
                {
                    "index": sh.get("hop_index"),
                    "name": sh.get("sys_name") or sh.get("switch_ip") or "Switch",
                    "ip": sh.get("switch_ip") or "",
                    "port": sh.get("egress_port") or "—",
                    "speed_mbps": sh.get("egress_speed_mbps"),
                    "vlan": sh.get("vlan_id"),
                    "next_hop_type": sh.get("next_hop_type") or "",
                }
            )
        if snmp_trace.get("target_mac"):
            snmp_target = {
                "mac": snmp_trace.get("target_mac"),
                "vendor": snmp_trace.get("target_vendor") or "Endpoint",
                "endpoint_port": snmp_trace.get("endpoint_port") or "—",
            }

    # 4. Saltos L3 (Traceroute / MTR)
    l3_hops: list[dict[str, Any]] = []
    l3_target: str | None = None
    tr = payload.get("traceroute")
    if isinstance(tr, dict) and tr.get("hops"):
        l3_target = tr.get("target")
        for h in tr["hops"][:12]:
            ip = h.get("ip")
            if not ip:
                continue
            l3_hops.append(
                {
                    "hop": h.get("hop"),
                    "ip": str(ip),
                    "hostname": h.get("hostname") or "",
                    "avg_ms": h.get("avg_ms"),
                    "loss_pct": h.get("loss_pct", 0),
                }
            )

    # 5. AP Wi-Fi conectado (si se ejecutó el escaneo Wi-Fi)
    wifi_ap: dict[str, Any] | None = None
    wifi_scan = payload.get("wifi_scan")
    if isinstance(wifi_scan, dict):
        for net in wifi_scan.get("networks") or []:
            if net.get("in_use"):
                wifi_ap = {
                    "ssid": net.get("ssid"),
                    "bssid": net.get("bssid"),
                    "channel": net.get("channel"),
                    "band": net.get("band"),
                    "signal_dbm": net.get("signal_dbm"),
                    "vendor": net.get("vendor") or "",
                }
                break

    # 6. Path-MTU (si se ejecutó)
    mtu_info = payload.get("path_mtu") if isinstance(payload.get("path_mtu"), dict) else None

    def _ip_sort_key(ip_val: str) -> tuple[int, str]:
        try:
            return (int(ipaddress.IPv4Address(ip_val)), "")
        except ValueError:
            return (2**32, ip_val)

    arp_hosts.sort(key=lambda h: _ip_sort_key(h["ip"]))

    return {
        "local": {
            "hostname": hostname,
            "interface": iface,
            "ipv4": local_ip,
            "mac": local_mac,
            "speed_mbps": local_speed,
        },
        "direct_switches": direct_switches,
        "wifi_ap": wifi_ap,
        "gateway": gateway,
        "snmp_hops": snmp_hops,
        "snmp_target": snmp_target,
        "l3_target": l3_target,
        "l3_hops": l3_hops,
        "arp_hosts": arp_hosts,
        "arp_total_extra": 0,
        "path_mtu": (
            {"target": mtu_info.get("target"), "mtu": mtu_info.get("path_mtu")}
            if mtu_info and mtu_info.get("path_mtu")
            else None
        ),
        "has_rich_data": bool(direct_switches or gateway or snmp_hops or l3_hops or arp_hosts or wifi_ap),
    }


def _clean_vendor_ascii(vendor: str | None, max_len: int = 36) -> str:
    txt = (vendor or "Desconocido").strip()
    if len(txt) <= max_len:
        return txt
    return txt[: max_len - 1].rstrip() + "…"


def render_topology_ascii(model: dict[str, Any], max_lan_hosts: int | None = None) -> str:
    """Renderiza el mapa de topología en ASCII limpio (<=78 cols) para terminal y .txt."""
    loc = model["local"]
    spd = _format_speed_short(loc.get("speed_mbps"))
    loc_meta = " · ".join(x for x in (loc.get("interface"), loc.get("ipv4"), spd) if x)
    lines: list[str] = [f"[TU EQUIPO] {loc['hostname']} ({loc_meta})"]

    branches: list[tuple[str, list[str]]] = []

    # Rama 1: Acceso L2 directo (LLDP / CDP o Wi-Fi)
    if model["direct_switches"]:
        for sw in model["direct_switches"]:
            extras = [f"Puerto {sw['port']}"]
            if sw.get("vlan"):
                extras.append(f"VLAN {sw['vlan']}")
            if sw.get("poe"):
                extras.append("PoE")
            if sw.get("mgmt_ip"):
                extras.append(f"IP {sw['mgmt_ip']}")
            sub: list[str] = []
            if sw.get("vendor"):
                sub.append(f"Fabricante: {sw['vendor']}")
            branches.append((f"[{sw['protocol']}] {sw['name']} ({', '.join(extras)})", sub))
    elif model.get("wifi_ap"):
        ap = model["wifi_ap"]
        branches.append(
            (
                f"[Wi-Fi AP] {ap['ssid']} ({ap['band']} ch{ap['channel']} · {ap['signal_dbm']} dBm)",
                [f"BSSID: {ap['bssid']} ({ap['vendor']})"],
            )
        )

    # Rama 2: Camino SNMP L2 salto a salto entre switches
    if model["snmp_hops"]:
        chain: list[str] = []
        for idx, sh in enumerate(model["snmp_hops"], start=1):
            sp = _format_speed_short(sh.get("speed_mbps"))
            meta = ", ".join(x for x in (sh.get("port"), sp, f"VLAN {sh['vlan']}" if sh.get("vlan") else "") if x)
            chain.append(f"Salto {idx}: {sh['name']} ({sh['ip']}) -> {meta}")
        if model.get("snmp_target"):
            t = model["snmp_target"]
            chain.append(f"Destino MAC: {t['mac']} ({t['vendor']}) en {t['endpoint_port']}")
        branches.append(("Traza L2 entre Switches (SNMP)", chain))

    # Rama 3: Gateway + Ruta L3 (Traceroute / Path-MTU)
    if model.get("gateway") or model["l3_hops"]:
        gw = model.get("gateway")
        gw_label = "[GATEWAY] Sin detectar"
        if gw:
            gw_parts = [gw["ip"]]
            if gw.get("vendor"):
                gw_parts.append(gw["vendor"])
            if gw.get("risk"):
                gw_parts.append(f"RIESGO:{gw['risk']}")
            gw_label = f"[GATEWAY] {' · '.join(gw_parts)}"

        l3_sub: list[str] = []
        if model["l3_hops"]:
            for h in model["l3_hops"]:
                if gw and h["ip"] == gw["ip"] and h["hop"] == 1:
                    continue
                rtt = f"{h['avg_ms']} ms" if h.get("avg_ms") is not None else "*"
                hn = f" ({h['hostname']})" if h.get("hostname") else ""
                l3_sub.append(f"L3 #{h['hop']}: {h['ip']}{hn} [{rtt}]")
        if model.get("path_mtu"):
            pm = model["path_mtu"]
            l3_sub.append(f"Path-MTU -> {pm['target']}: {pm['mtu']} bytes")
        branches.append((gw_label, l3_sub))

    # Rama 4: Equipos descubiertos en LAN (ARP / Perfilador)
    all_arp = model["arp_hosts"]
    if all_arp:
        shown_arp = all_arp[:max_lan_hosts] if max_lan_hosts is not None else all_arp
        extra_cnt = max(0, len(all_arp) - len(shown_arp)) + int(model.get("arp_total_extra") or 0)
        arp_sub: list[str] = []
        for a in shown_arp:
            badge = f" [!{a['risk']}]" if a.get("risk") else ""
            arp_sub.append(f"{a['ip']:15s}  {_clean_vendor_ascii(a.get('vendor'))}{badge}")
        if extra_cnt > 0:
            arp_sub.append(f"... y {extra_cnt} equipos más en el segmento")
        branches.append((f"Segmento LAN (ARP: {len(all_arp) + int(model.get('arp_total_extra') or 0)} hosts)", arp_sub))

    if not branches:
        lines.append("  └─ (Sin vecinos aún: ejecuta Auto-Test [1], LLDP [3], ARP [5] o Traceroute [7])")
        return "\n".join(lines)

    for b_idx, (title, children) in enumerate(branches):
        is_last_b = b_idx == len(branches) - 1
        conn = "└─" if is_last_b else "├─"
        pad = "   " if is_last_b else "│  "
        lines.append(f"  {conn} {title}")
        for c_idx, child in enumerate(children):
            c_conn = "└─" if c_idx == len(children) - 1 else "├─"
            lines.append(f"  {pad}{c_conn} {child}")

    return "\n".join(lines)


def render_topology_mermaid(model: dict[str, Any]) -> str:
    """Genera un diagrama Mermaid `flowchart LR` válido listo para incrustar en Markdown (.md)."""
    loc = model["local"]
    spd = _format_speed_short(loc.get("speed_mbps"))
    loc_label = _clean_mermaid_label(
        " | ".join(x for x in (loc["hostname"], loc.get("interface"), loc.get("ipv4"), spd) if x)
    )
    lines: list[str] = ["flowchart LR", f'    local["{loc_label}"]']

    upstream_anchor = "local"

    # 1. Switch directo LLDP/CDP o Wi-Fi AP
    if model["direct_switches"]:
        for idx, sw in enumerate(model["direct_switches"]):
            sw_id = f"sw_{idx}"
            sw_parts = [sw["name"]]
            if sw.get("mgmt_ip"):
                sw_parts.append(sw["mgmt_ip"])
            if sw.get("vlan"):
                sw_parts.append(f"VLAN {sw['vlan']}")
            sw_label = _clean_mermaid_label(" | ".join(sw_parts))
            edge_label = _clean_mermaid_label(f"{sw['protocol']} {sw['port']}")
            lines.append(f'    {sw_id}["{sw_label}"]')
            lines.append(f'    local -->|"{edge_label}"| {sw_id}')
            if idx == 0:
                upstream_anchor = sw_id
    elif model.get("wifi_ap"):
        ap = model["wifi_ap"]
        ap_label = _clean_mermaid_label(f"Wi-Fi {ap['ssid']} | {ap['band']} ch{ap['channel']}")
        lines.append(f'    wifi_ap["{ap_label}"]')
        lines.append(f'    local -->|"{ap["signal_dbm"]} dBm"| wifi_ap')
        upstream_anchor = "wifi_ap"

    # 2. Gateway L3
    gw_anchor = upstream_anchor
    if model.get("gateway"):
        gw = model["gateway"]
        gw_parts = ["Gateway", gw["ip"]]
        if gw.get("vendor"):
            gw_parts.append(gw["vendor"])
        if gw.get("risk"):
            gw_parts.append(f"RIESGO {gw['risk']}")
        gw_label = _clean_mermaid_label(" | ".join(gw_parts))
        lines.append(f'    gw["{gw_label}"]')
        lines.append(f"    {upstream_anchor} --> gw")
        gw_anchor = "gw"

    # 3. Saltos L2 SNMP
    if model["snmp_hops"]:
        prev = upstream_anchor
        for idx, sh in enumerate(model["snmp_hops"]):
            sid = f"snmp_{idx}"
            sh_label = _clean_mermaid_label(f"{sh['name']} | {sh['ip']}")
            edge = _clean_mermaid_label(
                " ".join(x for x in (sh.get("port"), _format_speed_short(sh.get("speed_mbps"))) if x) or "L2"
            )
            lines.append(f'    {sid}["{sh_label}"]')
            lines.append(f'    {prev} -->|"{edge}"| {sid}')
            prev = sid
        if model.get("snmp_target"):
            t = model["snmp_target"]
            t_label = _clean_mermaid_label(f"MAC {t['mac']} | {t['vendor']}")
            lines.append(f'    snmp_dst["{t_label}"]')
            lines.append(f'    {prev} -->|"{_clean_mermaid_label(t["endpoint_port"])}"| snmp_dst')

    # 4. Saltos L3 Traceroute + Path-MTU
    if model["l3_hops"]:
        prev = gw_anchor
        for idx, h in enumerate(model["l3_hops"]):
            if model.get("gateway") and h["ip"] == model["gateway"]["ip"] and h["hop"] == 1:
                continue
            hid = f"l3_{idx}"
            h_label = _clean_mermaid_label(f"{h['ip']}" + (f" | {h['hostname']}" if h.get("hostname") else ""))
            rtt = f"{h['avg_ms']} ms" if h.get("avg_ms") is not None else "L3"
            lines.append(f'    {hid}["{h_label}"]')
            lines.append(f'    {prev} -->|"{rtt}"| {hid}')
            prev = hid
        if model.get("path_mtu"):
            pm = model["path_mtu"]
            lines.append(f'    mtu_note["Path-MTU: {pm["mtu"]} B"]')
            lines.append(f"    {prev} -.-> mtu_note")
    elif model.get("path_mtu"):
        pm = model["path_mtu"]
        pm_label = _clean_mermaid_label(f"{pm['target']} | MTU {pm['mtu']} B")
        lines.append(f'    mtu_dst["{pm_label}"]')
        lines.append(f'    {gw_anchor} -->|"Path-MTU"| mtu_dst')

    # 5. Vecinos LAN (ARP) colgados del switch/gateway local (máx. 8 en el grafo para legibilidad)
    lan_anchor = upstream_anchor if upstream_anchor != "local" else gw_anchor
    for idx, a in enumerate(model["arp_hosts"][:8]):
        aid = f"lan_{idx}"
        parts = [a["ip"], a["vendor"][:20]]
        if a.get("risk"):
            parts.append(f"RIESGO {a['risk']}")
        lines.append(f'    {aid}["{_clean_mermaid_label(" | ".join(parts))}"]')
        lines.append(f"    {lan_anchor} --- {aid}")

    return "\n".join(lines)
