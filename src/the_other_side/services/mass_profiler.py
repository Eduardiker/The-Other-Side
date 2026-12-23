"""Perfilador masivo de IPs (Recon 360°): extrae MAC/fabricante, DNS/NetBIOS, SNMP, puertos, banners, TLS, OS/tipo y riesgo en paralelo."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from pathlib import Path
from typing import Any

from the_other_side.services.discovery import _active_subnet_poke, _read_os_arp_table
from the_other_side.services.latency import ping_once, reverse_dns
from the_other_side.services.mac_oui import mac_oui_service, normalize_mac
from the_other_side.services.port_tools import KNOWN_SERVICES, _grab_banner, _probe_tls_cert
from the_other_side.services.security_audit import AUDIT_TCP_RULES, SEVERITY_ORDER, _compute_overall_risk
from the_other_side.services.snmp_l2 import (
    OID_SYS_DESCR,
    OID_SYS_NAME,
    AsyncSnmpClient,
    _bytes_to_str,
)

# 22 puertos de alto valor para identificar cualquier equipo en segundos
MASS_PROFILE_PORTS: list[int] = [
    21, 22, 23, 53, 80, 135, 139, 389, 443, 445, 554,
    1433, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8291, 8443, 9100,
]

# Paquete estándar NetBIOS Node Status Request (UDP/137, 50 bytes)
_NBSTAT_QUERY = (
    b"\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
    b"\x00\x21\x00\x01"
)

_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
_RANGE_SHORT_RE = re.compile(r"\b((?:\d{1,3}\.){3})(\d{1,3})-(\d{1,3})\b")
_RANGE_FULL_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})-((?:\d{1,3}\.){3}\d{1,3})\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _ip_sort_key(ip_val: str) -> tuple[int, str]:
    try:
        return (int(ipaddress.IPv4Address(ip_val)), "")
    except ValueError:
        return (2**32, ip_val)


def extract_ip_targets(raw_input: str, max_hosts: int = 512) -> tuple[list[str], list[str], list[str]]:
    """Extrae IPs desde CIDR (/24), rango (10.0.0.1-50), lista pegada o archivo .txt/.csv.

    Devuelve (lista_ips_ordenadas, subredes_detectadas, avisos).
    """
    text = (raw_input or "").strip()
    warnings: list[str] = []
    cidrs_found: list[str] = []

    if not text:
        return [], [], ["No se introdujeron IPs ni subredes."]

    # Si el texto es una ruta de archivo existente, leemos su contenido
    if "\n" not in text and len(text) < 260:
        try:
            candidate_path = Path(text).expanduser()
            if candidate_path.is_file():
                text = candidate_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            pass

    found: set[str] = set()

    def _add_ip(ip_s: str) -> None:
        if len(found) >= max_hosts:
            return
        try:
            found.add(str(ipaddress.IPv4Address(ip_s)))
        except ValueError:
            pass

    # 1. Subredes CIDR (ej. 192.168.202.0/24)
    for m in _CIDR_RE.finditer(text):
        cidr_s = m.group(0)
        try:
            net = ipaddress.IPv4Network(cidr_s, strict=False)
            cidrs_found.append(str(net))
            if net.num_addresses > max_hosts + 2:
                warnings.append(f"Subred {net} acotada a los primeros {max_hosts} hosts.")
            for host in net.hosts():
                if len(found) >= max_hosts:
                    break
                found.add(str(host))
        except ValueError:
            continue
    text_wo_cidr = _CIDR_RE.sub(" ", text)

    # 2. Rangos completos (ej. 192.168.1.10-192.168.1.50)
    for m in _RANGE_FULL_RE.finditer(text_wo_cidr):
        try:
            start_i = int(ipaddress.IPv4Address(m.group(1)))
            end_i = int(ipaddress.IPv4Address(m.group(2)))
            if start_i > end_i:
                start_i, end_i = end_i, start_i
            if end_i - start_i + 1 > max_hosts:
                warnings.append(f"Rango {m.group(0)} acotado a {max_hosts} IPs.")
            for val in range(start_i, min(end_i + 1, start_i + max_hosts)):
                if len(found) >= max_hosts:
                    break
                found.add(str(ipaddress.IPv4Address(val)))
        except ValueError:
            continue
    text_wo_full = _RANGE_FULL_RE.sub(" ", text_wo_cidr)

    # 3. Rangos cortos (ej. 192.168.1.1-50)
    for m in _RANGE_SHORT_RE.finditer(text_wo_full):
        prefix, a_s, b_s = m.group(1), m.group(2), m.group(3)
        a, b = int(a_s), int(b_s)
        if a > b:
            a, b = b, a
        for last_oct in range(max(0, a), min(255, b) + 1):
            _add_ip(f"{prefix}{last_oct}")
    text_rest = _RANGE_SHORT_RE.sub(" ", text_wo_full)

    # 4. IPs individuales sueltas (pegadas desde logs, Excel, switches, etc.)
    for m in _IPV4_RE.finditer(text_rest):
        _add_ip(m.group(0))

    ordered = sorted(found, key=_ip_sort_key)
    return ordered, cidrs_found, warnings


def parse_nbstat_response(data: bytes) -> dict[str, str | None]:
    """Parsea una respuesta UDP/137 NetBIOS Node Status (nombre de equipo, dominio/workgroup y MAC)."""
    result: dict[str, str | None] = {"name": None, "domain": None, "mac": None}
    if not data or len(data) < 57:
        return result

    # Saltar cabecera DNS/NBNS (12 bytes) + nombre QNAME codificado (termina en 0x00) + tipo/clase/TTL/rdlen
    idx = 12
    while idx < len(data) and data[idx] != 0:
        step = data[idx]
        if (step & 0xC0) == 0xC0:
            idx += 2
            break
        idx += step + 1
    else:
        idx += 1  # saltar 0x00

    # 2 (type) + 2 (class) + 4 (ttl) + 2 (rdlength) = 10 bytes
    idx += 10
    if idx >= len(data):
        return result

    num_names = data[idx]
    idx += 1
    for _ in range(num_names):
        if idx + 18 > len(data):
            break
        raw_name = data[idx : idx + 15].decode("ascii", errors="ignore").strip()
        suffix = data[idx + 15]
        flags = int.from_bytes(data[idx + 16 : idx + 18], "big")
        is_group = bool(flags & 0x8000)
        idx += 18

        if suffix == 0x00 and raw_name:
            if not is_group and not result["name"]:
                result["name"] = raw_name
            elif is_group and not result["domain"]:
                result["domain"] = raw_name

    # Tras los nombres vienen 6 bytes con la dirección MAC del adaptador NetBIOS
    if idx + 6 <= len(data):
        mac_bytes = data[idx : idx + 6]
        if any(b != 0 for b in mac_bytes):
            mac_raw = ":".join(f"{b:02X}" for b in mac_bytes)
            norm, _ = normalize_mac(mac_raw)
            result["mac"] = norm

    return result


async def probe_netbios_name(ip: str, port: int = 137, timeout_sec: float = 0.35) -> dict[str, str | None]:
    """Consulta de forma no intrusiva el nombre NetBIOS, dominio y MAC vía UDP/137."""
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()

    class _NbProtocol(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            if not fut.done():
                fut.set_result(data)

        def error_received(self, exc: Exception) -> None:
            if not fut.done():
                fut.set_exception(exc)

    transport = None
    try:
        transport, _ = await loop.create_datagram_endpoint(_NbProtocol, remote_addr=(ip, port))
        transport.sendto(_NBSTAT_QUERY)
        raw = await asyncio.wait_for(fut, timeout=timeout_sec)
        return parse_nbstat_response(raw)
    except Exception:
        return {"name": None, "domain": None, "mac": None}
    finally:
        if transport is not None:
            transport.close()


def guess_os_from_ttl(ttl: int | None) -> str | None:
    if ttl is None:
        return None
    if ttl <= 64:
        return f"Linux/Unix/Red (TTL {ttl})"
    if ttl <= 128:
        return f"Windows (TTL {ttl})"
    return f"Switch/Router (TTL {ttl})"


def classify_device_fingerprint(
    vendor: str | None,
    open_ports: list[int],
    banners: list[str],
    snmp_descr: str | None,
    netbios_name: str | None,
    ttl: int | None,
) -> str:
    """Etiqueta automáticamente el tipo probable del dispositivo combinando L2, puertos, banners y SNMP."""
    v = (vendor or "").lower()
    s = (snmp_descr or "").lower()
    b = " ".join(banners).lower()
    pset = set(open_ports)

    if 8291 in pset or 8728 in pset or "mikrotik" in v or "routerboard" in v or "routeros" in s:
        return "Router/SW MikroTik"
    if 9100 in pset or any(k in v for k in ("brother", "kyocera", "ricoh", "xerox", "lexmark", "epson", "canon")):
        return "Impresora"
    if 554 in pset or any(k in v for k in ("axis", "hikvision", "dahua", "hanwha", "mobotix", "vivitek")):
        return "Cámara IP / NVR"
    if any(k in v for k in ("d&m holdings", "denon", "marantz", "sonos", "bose", "yamaha")):
        return "Equipo AV / Audio"
    if any(k in s for k in ("cisco", "catalyst", "procurve", "aruba", "forti", "junos", "switch", "edgeos", "unifi")) or any(
        k in v for k in ("cisco", "aruba", "juniper", "fortinet", "ubiquiti", "cloud network", "netgear", "tp-link", "d-link", "huawei", "zyxel")
    ):
        return "Switch / Red / AP"
    if 2375 in pset:
        return "Host Docker"
    if pset & {1433, 3306, 5432, 6379, 27017}:
        return "Servidor BD"
    if 3389 in pset or (445 in pset and 135 in pset) or (netbios_name and (ttl is None or ttl > 64)):
        return "Servidor Windows" if (3389 in pset or 389 in pset or 53 in pset) else "PC Windows"
    if 22 in pset and any(k in b for k in ("ubuntu", "debian", "openssh", "dropbear", "centos", "alpine")):
        return "Servidor Linux"
    if any(k in v for k in ("synology", "qnap", "western digital", "asustor")):
        return "NAS / Almacenamiento"
    if 22 in pset:
        return "Linux / Appliance"
    if pset & {80, 443, 8080, 8443}:
        return "Equipo / Panel Web"
    if 23 in pset:
        return "Equipo Telnet / IoT"
    if ttl is not None:
        if ttl > 128:
            return "Equipo de Red"
        if ttl > 64:
            return "Equipo Windows"
        return "Equipo Linux / IoT"
    return "Host LAN"


async def _profile_single_ip(
    ip: str,
    arp_mac: str | None,
    ports: list[int],
    snmp_communities: tuple[str, ...],
    snmp_port: int,
    nbns_port: int,
    timeout_sec: float,
    do_ping: bool,
) -> dict[str, Any]:
    """Recopila en paralelo toda la información disponible de una IP concreta."""
    port_sem = asyncio.Semaphore(16)

    async def _scan_port(port: int) -> dict[str, Any] | None:
        async with port_sem:
            t_start = time.perf_counter()
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout_sec)
                rtt = round((time.perf_counter() - t_start) * 1000.0, 1)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            except Exception:
                return None

            banner, title = await _grab_banner(ip, port, ip, min(timeout_sec + 0.15, 0.7))
            tls_cn: str | None = None
            if port in (443, 8443):
                subj, _, _ = await _probe_tls_cert(ip, port, ip, min(timeout_sec + 0.2, 0.8))
                if subj and not subj.startswith("Certificado TLS presente"):
                    tls_cn = subj

            rule = AUDIT_TCP_RULES.get(port)
            severity = rule["severity"] if rule else "INFO"
            if port == 22 and banner and banner.upper().startswith("SSH-1."):
                severity = "CRITICO"

            return {
                "port": port,
                "service": rule["service"] if rule else KNOWN_SERVICES.get(port, f"TCP/{port}"),
                "rtt_ms": rtt,
                "banner": banner,
                "http_title": title,
                "tls_cn": tls_cn,
                "severity": severity,
            }

    async def _check_snmp() -> dict[str, Any] | None:
        for comm in snmp_communities:
            client = AsyncSnmpClient(host=ip, community=comm, port=snmp_port, timeout=max(0.45, timeout_sec))
            try:
                res = await client.get([OID_SYS_NAME, OID_SYS_DESCR])
            except Exception:
                res = {}
            if res:
                return {
                    "community": comm,
                    "sys_name": _bytes_to_str(res.get(OID_SYS_NAME)) or None,
                    "sys_descr": _bytes_to_str(res.get(OID_SYS_DESCR)) or None,
                    "is_default": comm in ("public", "private"),
                    "severity": "CRITICO" if comm == "private" else ("ALTO" if comm == "public" else "INFO"),
                }
        return None

    async def _check_ping() -> tuple[bool, float | None, int | None]:
        if not do_ping:
            return False, None, None
        ok, rtt, ttl, _, _ = await ping_once(ip, timeout_sec=min(0.6, timeout_sec + 0.2))
        return ok, (round(rtt, 1) if rtt is not None else None), ttl

    tcp_task = asyncio.gather(*[_scan_port(p) for p in ports])
    ptr_task = reverse_dns(ip, timeout=0.35)
    nb_task = probe_netbios_name(ip, port=nbns_port, timeout_sec=0.35)
    snmp_task = _check_snmp() if snmp_communities else asyncio.sleep(0, result=None)
    ping_task = _check_ping()

    raw_ports, ptr_name, nb_info, snmp_info, (ping_ok, ping_rtt, ping_ttl) = await asyncio.gather(
        tcp_task, ptr_task, nb_task, snmp_task, ping_task
    )

    open_ports = sorted([p for p in raw_ports if p is not None], key=lambda x: x["port"])
    mac = arp_mac or nb_info.get("mac")
    vendor = mac_oui_service.lookup_sync_offline(mac).vendor if mac else None

    alive = bool(open_ports or snmp_info or ping_ok or arp_mac or nb_info.get("name"))

    # Nombre principal priorizando SNMP sysName > NetBIOS > DNS PTR > TLS CN > HTTP Title
    primary_name = (
        (snmp_info.get("sys_name") if snmp_info else None)
        or nb_info.get("name")
        or ptr_name
        or next((p["tls_cn"] for p in open_ports if p.get("tls_cn")), None)
    )

    # Evidencias / detalles interesantes (títulos web, banners SSH, sysDescr, dominio NetBIOS)
    highlights: list[str] = []
    if nb_info.get("domain"):
        highlights.append(f"Dom:{nb_info['domain']}")
    if snmp_info and snmp_info.get("sys_descr"):
        highlights.append(f"SNMP:{snmp_info['sys_descr'][:48]}")
    for p in open_ports:
        if p.get("http_title"):
            highlights.append(f"Web:{p['http_title'][:36]}")
        elif p.get("banner") and p["port"] in (21, 22, 23):
            highlights.append(f"{p['port']}:{p['banner'][:36]}")

    # Riesgo de seguridad
    risk_findings: list[dict[str, Any]] = [
        {"severity": p["severity"], "service": p["service"], "port": p["port"]}
        for p in open_ports
        if p["severity"] in ("CRITICO", "ALTO", "MEDIO", "BAJO")
    ]
    if snmp_info and snmp_info.get("is_default"):
        risk_findings.append(
            {"severity": snmp_info["severity"], "service": f"SNMP('{snmp_info['community']}')", "port": snmp_port}
        )
    overall_risk, risk_score = _compute_overall_risk(risk_findings)
    if overall_risk == "LIMPIO" and alive:
        overall_risk = "OK"

    banners = [x for p in open_ports for x in (p.get("banner"), p.get("http_title")) if x]
    device_type = classify_device_fingerprint(
        vendor=vendor,
        open_ports=[p["port"] for p in open_ports],
        banners=banners,
        snmp_descr=snmp_info.get("sys_descr") if snmp_info else None,
        netbios_name=nb_info.get("name"),
        ttl=ping_ttl,
    )

    rtt_best = ping_rtt
    if rtt_best is None and open_ports:
        rtt_best = min(p["rtt_ms"] for p in open_ports)

    return {
        "ip": ip,
        "alive": alive,
        "rtt_ms": rtt_best,
        "ttl": ping_ttl,
        "os_guess": guess_os_from_ttl(ping_ttl),
        "mac": mac,
        "vendor": vendor,
        "name": primary_name,
        "ptr": ptr_name,
        "netbios_name": nb_info.get("name"),
        "netbios_domain": nb_info.get("domain"),
        "snmp_community": snmp_info.get("community") if snmp_info else None,
        "snmp_sys_name": snmp_info.get("sys_name") if snmp_info else None,
        "snmp_sys_descr": snmp_info.get("sys_descr") if snmp_info else None,
        "device_type": device_type,
        "open_ports": open_ports,
        "highlights": highlights[:3],
        "risk": overall_risk,
        "risk_score": risk_score,
    }


def _build_hardening_snippets(hosts: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Genera bloques rápidos de remediación cuando detecta patrones frecuentes (MikroTik, SNMP default)."""
    snippets: list[dict[str, str]] = []
    mikrotik_insecure = [
        h["ip"]
        for h in hosts
        if "MikroTik" in (h.get("device_type") or "")
        and any(p["port"] in (21, 23, 80, 8728) for p in h.get("open_ports") or [])
    ]
    if mikrotik_insecure:
        snippets.append(
            {
                "title": f"Bastionado rápido RouterOS ({len(mikrotik_insecure)} MikroTik con Telnet/FTP/HTTP)",
                "targets": ", ".join(mikrotik_insecure[:10]) + ("..." if len(mikrotik_insecure) > 10 else ""),
                "commands": (
                    "/ip service disable telnet,ftp,www,api\n"
                    "/ip service set ssh,winbox address=<TU_VLAN_GESTION>/24"
                ),
            }
        )

    snmp_default = [
        f"{h['ip']} ({h['snmp_community']})"
        for h in hosts
        if h.get("snmp_community") in ("public", "private")
    ]
    if snmp_default:
        snippets.append(
            {
                "title": f"SNMP por defecto detectado en {len(snmp_default)} equipo(s)",
                "targets": ", ".join(snmp_default[:10]),
                "commands": "Desactivar comunidades 'public'/'private', restringir por ACL de gestión y migrar a SNMPv3 (authPriv).",
            }
        )
    return snippets


async def profile_ips_batch(
    raw_targets: str,
    interface: str | None = None,
    snmp_communities: tuple[str, ...] = ("public",),
    snmp_port: int = 161,
    nbns_port: int = 137,
    ports: list[int] | None = None,
    timeout_sec: float | None = None,
    include_offline: bool | None = None,
    do_ping: bool = True,
) -> dict[str, Any]:
    """Perfila un conjunto de IPs (subred, rango, lista o archivo) extrayendo toda la información en paralelo."""
    t0 = time.perf_counter()
    targets, cidrs, warnings = extract_ip_targets(raw_targets)
    if not targets:
        return {
            "scope": raw_targets.strip(),
            "total_targets": 0,
            "alive_count": 0,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "hosts": [],
            "type_summary": {},
            "risk_counts": {"CRITICO": 0, "ALTO": 0, "MEDIO": 0, "BAJO": 0, "OK": 0},
            "hardening_snippets": [],
            "warnings": warnings,
        }

    # Despertar ARP en subredes CIDR locales para obtener MAC + fabricante de todos los hosts
    for cidr in cidrs[:2]:
        try:
            await _active_subnet_poke(cidr)
        except Exception:
            pass

    arp_macs: dict[str, str] = {}
    for row in _read_os_arp_table(interface):
        ip = row.get("ip")
        mac = row.get("mac")
        if ip and mac:
            norm, _ = normalize_mac(mac)
            if norm:
                arp_macs[str(ip)] = norm

    scan_ports = ports or MASS_PROFILE_PORTS
    # Auto-ajuste de timeout y si mostramos offline (listas pequeñas sí; /24 solo vivos)
    eff_timeout = timeout_sec if timeout_sec is not None else (0.38 if len(targets) > 32 else 0.55)
    show_offline = include_offline if include_offline is not None else (len(targets) <= 16 and not cidrs)

    host_sem = asyncio.Semaphore(32)

    async def _run_one(ip: str) -> dict[str, Any]:
        async with host_sem:
            return await _profile_single_ip(
                ip=ip,
                arp_mac=arp_macs.get(ip),
                ports=scan_ports,
                snmp_communities=snmp_communities,
                snmp_port=snmp_port,
                nbns_port=nbns_port,
                timeout_sec=eff_timeout,
                do_ping=do_ping,
            )

    all_results = await asyncio.gather(*[_run_one(ip) for ip in targets])
    alive_hosts = [h for h in all_results if h["alive"]]
    visible_hosts = all_results if show_offline else alive_hosts
    visible_hosts.sort(key=lambda h: _ip_sort_key(h["ip"]))

    type_summary: dict[str, int] = {}
    risk_counts = {"CRITICO": 0, "ALTO": 0, "MEDIO": 0, "BAJO": 0, "OK": 0}
    for h in alive_hosts:
        dt = h["device_type"]
        type_summary[dt] = type_summary.get(dt, 0) + 1
        rk = h["risk"] if h["risk"] in risk_counts else "OK"
        risk_counts[rk] += 1

    return {
        "scope": raw_targets.strip()[:80],
        "total_targets": len(targets),
        "alive_count": len(alive_hosts),
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "hosts": visible_hosts,
        "type_summary": dict(sorted(type_summary.items(), key=lambda kv: -kv[1])),
        "risk_counts": risk_counts,
        "hardening_snippets": _build_hardening_snippets(alive_hosts),
        "warnings": warnings,
    }
