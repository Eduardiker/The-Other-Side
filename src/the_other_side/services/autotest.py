"""Auto-Test 1-Clic estilo Fluke LinkRunner: Capa 1, DHCP, Gateway, DNS y salida Internet."""

from __future__ import annotations

import asyncio
import platform
import re
import shutil
import socket
import subprocess
import time

import httpx

from the_other_side.models import AutoTestResponse, AutoTestStep
from the_other_side.services.discovery import _read_os_arp_table
from the_other_side.services.interfaces import list_interfaces
from the_other_side.services.latency import ping_once
from the_other_side.services.mac_oui import mac_oui_service, normalize_mac


def get_system_dns_servers() -> list[str]:
    """Lee los servidores DNS configurados en Linux (`/etc/resolv.conf`) o Windows (`ipconfig /all`)."""
    servers: list[str] = []
    system = platform.system().lower()
    try:
        if system != "windows":
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1] not in servers:
                            servers.append(parts[1])
        else:
            out = subprocess.check_output(["ipconfig", "/all"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            in_dns = False
            for line in out.splitlines():
                if re.search(r"DNS Servers|Servidores DNS", line, re.IGNORECASE):
                    in_dns = True
                    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                    if m and m.group(1) not in servers:
                        servers.append(m.group(1))
                elif in_dns:
                    if ":" in line:
                        in_dns = False
                    else:
                        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                        if m and m.group(1) not in servers:
                            servers.append(m.group(1))
    except Exception:
        pass
    return servers


def detect_dhcp_server(interface: str) -> str | None:
    """Detecta la IP del servidor DHCP activo para la interfaz (Linux nmcli/leases, Windows ipconfig)."""
    system = platform.system().lower()
    try:
        if system == "linux":
            if shutil.which("nmcli"):
                out = subprocess.check_output(
                    ["nmcli", "-f", "DHCP4.OPTION", "device", "show", interface],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                )
                m = re.search(r"dhcp_server_identifier\s*=\s*(\d{1,3}(?:\.\d{1,3}){3})", out)
                if m:
                    return m.group(1)
            # Revisar archivos de lease comunes (dhclient / systemd-networkd)
            import glob

            for pattern in ("/run/systemd/netif/leases/*", "/var/lib/dhcp/dhclient*.leases", "/var/lib/NetworkManager/*.lease"):
                for path in glob.glob(pattern):
                    try:
                        txt = open(path, "r", encoding="utf-8", errors="ignore").read()
                        m = re.search(r"(?:SERVER_ADDRESS|dhcp-server-identifier)[=\s]+(\d{1,3}(?:\.\d{1,3}){3})", txt)
                        if m:
                            return m.group(1)
                    except Exception:
                        pass
        elif system == "windows":
            out = subprocess.check_output(["ipconfig", "/all"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            m = re.search(r"(?:DHCP Server|Servidor DHCP)[^\d]*(\d{1,3}(?:\.\d{1,3}){3})", out, re.IGNORECASE)
            if m:
                return m.group(1)
    except Exception:
        pass
    return None


async def _measure_system_dns(hostname: str) -> tuple[bool, float, list[str], str | None]:
    t0 = time.perf_counter()
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(loop.getaddrinfo(hostname, None, family=socket.AF_INET), timeout=3.0)
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        ips = sorted({str(info[4][0]) for info in infos})
        return True, elapsed, ips, None
    except Exception as exc:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return False, elapsed, [], str(exc)


async def _tcp_connect_ms(host: str, port: int, timeout: float = 2.5) -> tuple[bool, float | None]:
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True, elapsed
    except Exception:
        return False, None


async def _fetch_public_ip() -> str | None:
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(2.5)) as client:
            resp = await client.get("https://api.ipify.org")
            if resp.status_code == 200:
                ip = resp.text.strip()
                if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip):
                    return ip
    except Exception:
        pass
    return None


async def run_port_autotest(
    interface: str,
    dns_test_domain: str = "cloudflare.com",
    check_public_ip: bool = True,
) -> AutoTestResponse:
    """Ejecuta un diagnóstico integral de punto de red en 5 pasos (Capa 1 -> IP/DHCP -> Gateway -> DNS -> Internet)."""
    t_start = time.perf_counter()
    steps: list[AutoTestStep] = []

    nics = {n.name: n for n in list_interfaces()}
    nic = nics.get(interface)
    if not nic:
        return AutoTestResponse(
            interface=interface,
            overall_status="fail",
            duration_ms=round((time.perf_counter() - t_start) * 1000.0, 1),
            steps=[
                AutoTestStep(
                    id="link",
                    name="1. Enlace físico (Capa 1)",
                    status="fail",
                    summary=f"La interfaz '{interface}' no existe.",
                )
            ],
        )

    # Paso 1: Capa 1 (Enlace físico, velocidad, dúplex, errores)
    if not nic.is_up:
        steps.append(
            AutoTestStep(
                id="link",
                name="1. Enlace físico (Capa 1)",
                status="fail",
                summary="Sin enlace físico (Link Down). Revisa latiguillo, roseta o puerto del switch.",
                details={"Interfaz": nic.name, "MTU": str(nic.mtu)},
            )
        )
    elif nic.health in ("warning", "critical"):
        steps.append(
            AutoTestStep(
                id="link",
                name="1. Enlace físico (Capa 1)",
                status="warn",
                summary=nic.hints[0] if nic.hints else f"Enlace UP degradado ({nic.speed_mbps} Mbps / {nic.duplex}).",
                details={
                    "Velocidad": f"{nic.speed_mbps} Mbps" if nic.speed_mbps else "Sin telemetría",
                    "Dúplex": nic.duplex,
                    "Errores RX/TX": f"{nic.rx_errors} / {nic.tx_errors}",
                },
            )
        )
    else:
        spd = f"{nic.speed_mbps} Mbps" if nic.speed_mbps else "UP"
        steps.append(
            AutoTestStep(
                id="link",
                name="1. Enlace físico (Capa 1)",
                status="pass",
                summary=f"Enlace activo ({spd}, {nic.duplex}) sin errores de trama.",
                details={
                    "Interfaz": nic.name,
                    "MAC": nic.mac or "N/D",
                    "Errores RX/TX": f"{nic.rx_errors} / {nic.tx_errors}",
                },
            )
        )

    # Paso 2: Direccionamiento IP y DHCP
    ipv4 = nic.ipv4[0] if nic.ipv4 else None
    dhcp_server = await asyncio.to_thread(detect_dhcp_server, interface)
    dns_servers = await asyncio.to_thread(get_system_dns_servers)

    if not ipv4:
        steps.append(
            AutoTestStep(
                id="ip_dhcp",
                name="2. Direccionamiento IP y DHCP",
                status="fail",
                summary="Sin dirección IPv4 asignada. Posible fallo de DHCP, VLAN incorrecta o bloqueo 802.1X.",
            )
        )
    elif ipv4.startswith("169.254."):
        steps.append(
            AutoTestStep(
                id="ip_dhcp",
                name="2. Direccionamiento IP y DHCP",
                status="fail",
                summary=f"Dirección APIPA ({ipv4}): el servidor DHCP no respondió en esta VLAN.",
                details={"IPv4": ipv4},
            )
        )
    else:
        steps.append(
            AutoTestStep(
                id="ip_dhcp",
                name="2. Direccionamiento IP y DHCP",
                status="pass",
                summary=f"IPv4 {ipv4} (máscara {nic.netmask or 'N/D'})" + (f" · DHCP {dhcp_server}" if dhcp_server else ""),
                details={
                    "IPv4": ipv4,
                    "Máscara": nic.netmask or "N/D",
                    "Servidor DHCP": dhcp_server or "No reportado / IP estática",
                },
            )
        )

    # Paso 3: Puerta de enlace (Ping + MAC + Fabricante)
    gw_ip = nic.gateway
    gw_mac: str | None = None
    gw_vendor: str | None = None

    if not gw_ip:
        steps.append(
            AutoTestStep(
                id="gateway",
                name="3. Puerta de enlace (Gateway)",
                status="warn" if ipv4 else "skip",
                summary="No hay puerta de enlace por defecto configurada en esta interfaz.",
            )
        )
    else:
        ok_gw, rtt_gw, ttl_gw, _, err_gw = await ping_once(gw_ip, timeout_sec=1.5)
        for row in _read_os_arp_table():
            if row.get("ip") == gw_ip and row.get("mac"):
                norm_m, _ = normalize_mac(str(row["mac"]))
                if norm_m:
                    gw_mac = norm_m
                    res = await mac_oui_service.lookup(norm_m, allow_online=True)
                    gw_vendor = res.vendor
                break

        if ok_gw:
            status_gw = "warn" if (rtt_gw or 0) > 15.0 else "pass"
            steps.append(
                AutoTestStep(
                    id="gateway",
                    name="3. Puerta de enlace (Gateway)",
                    status=status_gw,
                    latency_ms=rtt_gw,
                    summary=f"Gateway {gw_ip} responde en {rtt_gw} ms" + (f" ({gw_vendor})" if gw_vendor else ""),
                    details={
                        "Gateway IP": gw_ip,
                        "MAC Gateway": gw_mac or "No en tabla ARP",
                        "Fabricante": gw_vendor or "—",
                        "TTL": str(ttl_gw or "—"),
                    },
                )
            )
        else:
            steps.append(
                AutoTestStep(
                    id="gateway",
                    name="3. Puerta de enlace (Gateway)",
                    status="fail",
                    summary=f"El gateway {gw_ip} no responde a ICMP ({err_gw or 'Timeout'}).",
                    details={"Gateway IP": gw_ip, "MAC Gateway": gw_mac or "—"},
                )
            )

    # Paso 4: Resolución DNS
    dns_ok, dns_ms, dns_ips, dns_err = await _measure_system_dns(dns_test_domain)
    if dns_ok:
        steps.append(
            AutoTestStep(
                id="dns",
                name="4. Resolución DNS",
                status="warn" if dns_ms > 200.0 else "pass",
                latency_ms=dns_ms,
                summary=f"'{dns_test_domain}' resuelto en {dns_ms} ms → {', '.join(dns_ips[:2])}",
                details={
                    "Servidores DNS": ", ".join(dns_servers) if dns_servers else "Resolución del sistema",
                    "Respuesta": ", ".join(dns_ips[:3]),
                },
            )
        )
    else:
        steps.append(
            AutoTestStep(
                id="dns",
                name="4. Resolución DNS",
                status="fail",
                latency_ms=dns_ms,
                summary=f"Fallo al resolver '{dns_test_domain}' ({dns_err or 'error DNS'}).",
                details={"Servidores DNS": ", ".join(dns_servers) if dns_servers else "Sin DNS"},
            )
        )

    # Paso 5: Conectividad externa / Internet & IP Pública
    inet_ok, inet_ms = await _tcp_connect_ms("1.1.1.1", 443, timeout=2.5)
    if not inet_ok:
        inet_ok, inet_ms = await _tcp_connect_ms("8.8.8.8", 53, timeout=2.5)

    public_ip = await _fetch_public_ip() if (inet_ok and check_public_ip) else None
    if inet_ok:
        steps.append(
            AutoTestStep(
                id="internet",
                name="5. Salida externa / WAN",
                status="pass",
                latency_ms=inet_ms,
                summary=f"Conectividad externa OK ({inet_ms} ms)" + (f" · IP pública {public_ip}" if public_ip else ""),
                details={"IP pública WAN": public_ip or "No detectada (posible proxy/firewall)"},
            )
        )
    else:
        steps.append(
            AutoTestStep(
                id="internet",
                name="5. Salida externa / WAN",
                status="warn",
                summary="Sin salida directa a Internet (normal en redes aisladas/OT o tras proxy corporativo).",
            )
        )

    # Estado global
    if any(s.status == "fail" for s in steps):
        overall = "fail"
    elif any(s.status == "warn" for s in steps):
        overall = "warn"
    else:
        overall = "pass"

    return AutoTestResponse(
        interface=interface,
        overall_status=overall,  # type: ignore[arg-type]
        duration_ms=round((time.perf_counter() - t_start) * 1000.0, 1),
        ipv4=ipv4,
        gateway_ip=gw_ip,
        gateway_mac=gw_mac,
        gateway_vendor=gw_vendor,
        dhcp_server=dhcp_server,
        dns_servers=dns_servers,
        public_ip=public_ip,
        steps=steps,
    )
