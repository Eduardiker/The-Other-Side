"""Auditoría defensiva de exposición de servicios inseguros, puertos de riesgo y SNMP por defecto."""

from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any

from the_other_side.services.discovery import _active_subnet_poke, _read_os_arp_table
from the_other_side.services.latency import resolve_host, reverse_dns, sanitize_target
from the_other_side.services.mac_oui import mac_oui_service, normalize_mac
from the_other_side.services.port_tools import _grab_banner
from the_other_side.services.snmp_l2 import (
    OID_SYS_DESCR,
    OID_SYS_NAME,
    AsyncSnmpClient,
    _bytes_to_str,
)

SEVERITY_ORDER = {"CRITICO": 0, "ALTO": 1, "MEDIO": 2, "BAJO": 3, "INFO": 4}
SEVERITY_WEIGHT = {"CRITICO": 40, "ALTO": 20, "MEDIO": 8, "BAJO": 3, "INFO": 0}

# Catálogo de puertos de riesgo o gestión con severidad y recomendación defensiva
AUDIT_TCP_RULES: dict[int, dict[str, str]] = {
    23: {
        "service": "Telnet",
        "severity": "CRITICO",
        "reason": "Protocolo de administración en texto claro (credenciales visibles en la red).",
        "remediation": "Deshabilitar Telnet inmediatamente y migrar a SSHv2 con acceso restringido a VLAN de gestión.",
    },
    513: {
        "service": "rlogin (Berkeley)",
        "severity": "CRITICO",
        "reason": "Servicio remoto heredado sin cifrado y basado en confianza de IP.",
        "remediation": "Desactivar rlogin/rsh y usar SSHv2.",
    },
    2375: {
        "service": "Docker API sin TLS",
        "severity": "CRITICO",
        "reason": "API de Docker expuesta sin cifrado ni autenticación (control total del host).",
        "remediation": "Cerrar el puerto 2375, enlazar solo al socket local o habilitar mTLS en 2376.",
    },
    6379: {
        "service": "Redis",
        "severity": "CRITICO",
        "reason": "Base de datos en memoria expuesta en red (frecuentemente sin contraseña o sin TLS).",
        "remediation": "Enlazar a 127.0.0.1, habilitar ACL/contraseña fuerte y filtrar por firewall.",
    },
    11211: {
        "service": "Memcached",
        "severity": "CRITICO",
        "reason": "Caché en memoria sin autenticación expuesta en red.",
        "remediation": "Restringir a localhost o red privada interna con firewall.",
    },
    27017: {
        "service": "MongoDB",
        "severity": "CRITICO",
        "reason": "Base de datos MongoDB accesible directamente desde la red.",
        "remediation": "Activar autenticación obligatoria, TLS y restringir el puerto al segmento de aplicación.",
    },
    21: {
        "service": "FTP",
        "severity": "ALTO",
        "reason": "Transferencia de archivos y credenciales en texto claro.",
        "remediation": "Sustituir FTP por SFTP (SSH) o FTPS explícito.",
    },
    445: {
        "service": "SMB / CIFS",
        "severity": "ALTO",
        "reason": "Servicio de compartición Windows/Samba expuesto (vector común de movimiento lateral/ransomware).",
        "remediation": "Desactivar SMBv1, exigir firma SMBv3 y limitar acceso por firewall/VLAN.",
    },
    1433: {
        "service": "MSSQL",
        "severity": "ALTO",
        "reason": "Motor SQL Server accesible directamente en red.",
        "remediation": "Restringir acceso a servidores de aplicación y exigir conexiones cifradas TLS.",
    },
    3306: {
        "service": "MySQL / MariaDB",
        "severity": "ALTO",
        "reason": "Base de datos SQL expuesta en la red.",
        "remediation": "Limitar `bind-address` o filtrar mediante firewall solo para clientes autorizados.",
    },
    3389: {
        "service": "RDP",
        "severity": "ALTO",
        "reason": "Escritorio remoto expuesto (objetivo habitual de fuerza bruta y exploits).",
        "remediation": "Exigir NLA + MFA, colocar detrás de VPN/bastión y restringir IPs origen.",
    },
    5432: {
        "service": "PostgreSQL",
        "severity": "ALTO",
        "reason": "Base de datos PostgreSQL accesible en red.",
        "remediation": "Restringir reglas `pg_hba.conf`, forzar `scram-sha-256` y SSL.",
    },
    5900: {
        "service": "VNC",
        "severity": "ALTO",
        "reason": "Control remoto gráfico a menudo sin cifrado o con contraseñas débiles.",
        "remediation": "No exponer VNC directamente; encapsularlo por túnel SSH o VPN.",
    },
    9200: {
        "service": "Elasticsearch HTTP",
        "severity": "ALTO",
        "reason": "API de búsqueda/logs expuesta en red.",
        "remediation": "Habilitar seguridad nativa (autenticación + TLS) y restringir a red de gestión.",
    },
    80: {
        "service": "HTTP plano",
        "severity": "MEDIO",
        "reason": "Servicio web o panel de administración sin cifrado TLS.",
        "remediation": "Redirigir todo el tráfico a HTTPS (443) y desactivar gestión por HTTP.",
    },
    139: {
        "service": "NetBIOS",
        "severity": "MEDIO",
        "reason": "Protocolo heredado de compartición/nombres innecesario en redes modernas.",
        "remediation": "Deshabilitar NetBIOS sobre TCP/IP en interfaces donde no sea imprescindible.",
    },
    389: {
        "service": "LDAP sin cifrar",
        "severity": "MEDIO",
        "reason": "Consultas y posibles autenticaciones de directorio en texto claro.",
        "remediation": "Migrar a LDAPS (636) o exigir StartTLS + firma LDAP.",
    },
    8080: {
        "service": "HTTP Alt / Proxy",
        "severity": "MEDIO",
        "reason": "Panel web o proxy HTTP sin cifrado.",
        "remediation": "Publicar detrás de proxy inverso con HTTPS y autenticación.",
    },
    8291: {
        "service": "MikroTik Winbox",
        "severity": "MEDIO",
        "reason": "Puerto de administración de router/switch accesible desde esta red.",
        "remediation": "Restringir Winbox (`allowed-address`) exclusivamente a la VLAN de administración.",
    },
    8728: {
        "service": "MikroTik API plano",
        "severity": "MEDIO",
        "reason": "API de administración sin cifrado TLS.",
        "remediation": "Desactivar `api` (8728) y usar `api-ssl` (8729) restringido por IP.",
    },
    9100: {
        "service": "JetDirect (Impresora)",
        "severity": "BAJO",
        "reason": "Puerto RAW de impresión accesible sin autenticación.",
        "remediation": "Aislar impresoras en su propia VLAN y permitir 9100 solo desde el servidor de impresión.",
    },
    22: {
        "service": "SSH",
        "severity": "INFO",
        "reason": "Administración remota cifrada SSH detectada.",
        "remediation": "Verificar que solo permite SSHv2, deshabilitar login root con contraseña y limitar a VLAN de gestión.",
    },
}

LAN_FAST_AUDIT_PORTS = [21, 23, 80, 389, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 8291, 9200, 27017]


def _compute_overall_risk(findings: list[dict[str, Any]]) -> tuple[str, int]:
    """Calcula nivel de riesgo global y puntuación de exposición (0-100)."""
    if not findings:
        return "LIMPIO", 0
    score = min(100, sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings))
    severities = {f["severity"] for f in findings}
    if "CRITICO" in severities:
        return "CRITICO", max(score, 80)
    if "ALTO" in severities:
        return "ALTO", max(score, 55)
    if "MEDIO" in severities:
        return "MEDIO", max(score, 25)
    if "BAJO" in severities:
        return "BAJO", max(score, 10)
    return "INFO", score


async def probe_default_snmp(
    host: str,
    port: int = 161,
    timeout_sec: float = 1.0,
    communities: tuple[str, ...] = ("public", "private"),
) -> list[dict[str, Any]]:
    """Comprueba de forma no intrusiva si un equipo responde a comunidades SNMPv2c por defecto."""
    hits: list[dict[str, Any]] = []
    for comm in communities:
        client = AsyncSnmpClient(host=host, community=comm, port=port, timeout=timeout_sec)
        try:
            res = await client.get([OID_SYS_NAME, OID_SYS_DESCR])
        except Exception:
            res = {}
        if res:
            sys_name = _bytes_to_str(res.get(OID_SYS_NAME)) or None
            sys_descr = _bytes_to_str(res.get(OID_SYS_DESCR)) or None
            severity = "CRITICO" if comm == "private" else "ALTO"
            hits.append(
                {
                    "host": host,
                    "port": port,
                    "protocol": "UDP",
                    "community": comm,
                    "severity": severity,
                    "service": f"SNMPv2c ('{comm}')",
                    "sys_name": sys_name,
                    "sys_descr": sys_descr,
                    "reason": (
                        "Comunidad por defecto 'private' activa (suele otorgar escritura/modificación de configuración)."
                        if comm == "private"
                        else "Comunidad por defecto 'public' activa (expone tablas MAC, VLANs, interfaces y modelo)."
                    ),
                    "remediation": "Desactivar comunidades por defecto ('public'/'private'), aplicar ACL de origen y migrar a SNMPv3 (authPriv).",
                }
            )
    return hits


async def audit_host_exposure(
    target: str,
    check_snmp_defaults: bool = True,
    snmp_port: int = 161,
    timeout_sec: float = 0.7,
    ports_subset: list[int] | None = None,
) -> dict[str, Any]:
    """Audita un equipo concreto en busca de puertos inseguros, banners legacy y SNMP por defecto."""
    clean = sanitize_target(target)
    t0 = time.perf_counter()
    resolved_ip = await resolve_host(clean)
    if not resolved_ip:
        return {
            "target": clean,
            "resolved_ip": None,
            "hostname": None,
            "overall_risk": "ERROR",
            "risk_score": 0,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "counts": {"CRITICO": 0, "ALTO": 0, "MEDIO": 0, "BAJO": 0, "INFO": 0},
            "findings": [],
            "warnings": [f"No se pudo resolver '{clean}' a una IPv4."],
        }

    ports = ports_subset or sorted(AUDIT_TCP_RULES.keys())
    sem = asyncio.Semaphore(32)

    async def _check_tcp(port: int) -> dict[str, Any] | None:
        async with sem:
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(resolved_ip, port), timeout=timeout_sec)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            except Exception:
                return None

            rule = AUDIT_TCP_RULES.get(
                port,
                {
                    "service": f"TCP/{port}",
                    "severity": "INFO",
                    "reason": "Servicio TCP abierto.",
                    "remediation": "Verificar necesidad del servicio.",
                },
            )
            severity = rule["severity"]
            reason = rule["reason"]
            remediation = rule["remediation"]

            banner, title = await _grab_banner(resolved_ip, port, clean, min(timeout_sec, 0.8))
            evidence = " · ".join(x for x in (title, banner) if x) or None

            # Detección especial: SSH versión 1.x obsoleta -> subir a CRITICO
            if port == 22 and banner and banner.upper().startswith("SSH-1."):
                severity = "CRITICO"
                reason = "Servidor SSH anuncia protocolo obsoleto SSH-1.x (vulnerable a ataques criptográficos)."
                remediation = "Desactivar SSHv1 y forzar exclusivamente SSHv2."

            return {
                "port": port,
                "protocol": "TCP",
                "service": rule["service"],
                "severity": severity,
                "evidence": evidence,
                "reason": reason,
                "remediation": remediation,
            }

    hostname_task = asyncio.create_task(reverse_dns(resolved_ip, timeout=0.5))
    tcp_task = asyncio.gather(*[_check_tcp(p) for p in ports])
    snmp_task = (
        probe_default_snmp(resolved_ip, port=snmp_port, timeout_sec=max(0.8, timeout_sec))
        if check_snmp_defaults
        else asyncio.sleep(0, result=[])
    )

    tcp_hits, snmp_hits, hostname = await asyncio.gather(tcp_task, snmp_task, hostname_task)

    findings: list[dict[str, Any]] = [h for h in tcp_hits if h is not None]
    for sh in snmp_hits:
        ev = " · ".join(x for x in (sh.get("sys_name"), sh.get("sys_descr")) if x) or None
        findings.append(
            {
                "port": sh["port"],
                "protocol": "UDP",
                "service": sh["service"],
                "severity": sh["severity"],
                "evidence": ev[:120] if ev else None,
                "reason": sh["reason"],
                "remediation": sh["remediation"],
            }
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["port"]))
    counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in ("CRITICO", "ALTO", "MEDIO", "BAJO", "INFO")}
    overall_risk, risk_score = _compute_overall_risk(findings)

    return {
        "target": clean,
        "resolved_ip": resolved_ip,
        "hostname": hostname,
        "overall_risk": overall_risk,
        "risk_score": risk_score,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "counts": counts,
        "findings": findings,
        "warnings": [],
    }


async def audit_lan_exposure(
    subnet_or_ips: str,
    interface: str | None = None,
    check_snmp_defaults: bool = True,
    timeout_sec: float = 0.45,
) -> dict[str, Any]:
    """Audita en paralelo los equipos de una subred (/24) o lista de IPs en busca de exposición crítica."""
    t0 = time.perf_counter()
    raw = (subnet_or_ips or "").strip()
    warnings: list[str] = []
    targets: list[str] = []

    if "," in raw:
        targets = [sanitize_target(x) for x in raw.split(",") if x.strip()][:64]
    elif "/" in raw:
        net = ipaddress.IPv4Network(raw, strict=False)
        if net.prefixlen < 24:
            warnings.append(f"Subred /{net.prefixlen} demasiado grande; se acota a los primeros 254 hosts.")
        # Despertar ARP en red local y priorizar hosts vivos
        await _active_subnet_poke(str(net))
        arp_ips: set[str] = set()
        for row in _read_os_arp_table(interface):
            ip_val = str(row.get("ip") or "")
            try:
                if ip_val and ipaddress.IPv4Address(ip_val) in net:
                    arp_ips.add(ip_val)
            except ValueError:
                continue
        all_hosts = [str(h) for h in list(net.hosts())[:254]]
        # Si la tabla ARP tiene hosts, auditamos esos; si no, escaneamos la subred /24
        targets = sorted(arp_ips, key=ipaddress.IPv4Address) if len(arp_ips) >= 2 else all_hosts
    else:
        targets = [sanitize_target(raw)]

    arp_macs: dict[str, str] = {}
    for row in _read_os_arp_table(interface):
        ip = row.get("ip")
        mac = row.get("mac")
        if ip and mac:
            norm, _ = normalize_mac(mac)
            if norm:
                arp_macs[ip] = norm

    sem = asyncio.Semaphore(20)

    async def _audit_one(ip: str) -> dict[str, Any] | None:
        async with sem:
            res = await audit_host_exposure(
                ip,
                check_snmp_defaults=check_snmp_defaults,
                timeout_sec=timeout_sec,
                ports_subset=LAN_FAST_AUDIT_PORTS,
            )
            if not res["findings"]:
                return None
            mac = arp_macs.get(ip)
            vendor = mac_oui_service.lookup_sync_offline(mac).vendor if mac else None
            res["mac"] = mac
            res["vendor"] = vendor
            return res

    def _ip_sort_key(ip_val: str | None) -> tuple[int, str]:
        try:
            return (int(ipaddress.IPv4Address(ip_val or "")), "")
        except ValueError:
            return (2**32, ip_val or "")

    audited = await asyncio.gather(*[_audit_one(ip) for ip in targets])
    exposed_hosts = [h for h in audited if h is not None]
    exposed_hosts.sort(
        key=lambda h: (SEVERITY_ORDER.get(h["overall_risk"], 9), -h["risk_score"], _ip_sort_key(h.get("resolved_ip")))
    )

    total_counts = {
        sev: sum(h["counts"].get(sev, 0) for h in exposed_hosts)
        for sev in ("CRITICO", "ALTO", "MEDIO", "BAJO", "INFO")
    }

    return {
        "scope": raw,
        "hosts_checked": len(targets),
        "hosts_with_findings": len(exposed_hosts),
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "counts": total_counts,
        "hosts": exposed_hosts,
        "warnings": warnings,
    }


async def audit_snmp_defaults_batch(
    hosts: list[str],
    port: int = 161,
    timeout_sec: float = 1.2,
) -> dict[str, Any]:
    """Comprueba en lote qué switches/equipos responden a comunidades SNMP por defecto ('public'/'private')."""
    t0 = time.perf_counter()
    clean_hosts = [sanitize_target(h) for h in hosts if h.strip()][:64]
    sem = asyncio.Semaphore(16)

    async def _one(h: str) -> list[dict[str, Any]]:
        async with sem:
            return await probe_default_snmp(h, port=port, timeout_sec=timeout_sec)

    nested = await asyncio.gather(*[_one(h) for h in clean_hosts])
    hits = [item for sub in nested for item in sub]
    hits.sort(key=lambda x: (SEVERITY_ORDER.get(x["severity"], 9), x["host"]))

    return {
        "checked_count": len(clean_hosts),
        "vulnerable_count": len({h["host"] for h in hits}),
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "hits": hits,
    }
