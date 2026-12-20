"""Escáner de puertos TCP con banner/TLS, comprobador DNS multi-servidor y Wake-on-LAN."""

from __future__ import annotations

import asyncio
import random
import re
import socket
import ssl
import struct
import time

from the_other_side.models import (
    DnsCheckRequest,
    DnsCheckResponse,
    DnsServerProbe,
    OpenPortInfo,
    PortScanRequest,
    PortScanResponse,
    WolRequest,
    WolResponse,
)
from the_other_side.services.latency import resolve_host, reverse_dns, sanitize_target
from the_other_side.services.mac_oui import normalize_mac

KNOWN_SERVICES: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB / CIFS",
    514: "Syslog",
    554: "RTSP (Cámara IP)",
    631: "IPP (Impresora)",
    636: "LDAPS",
    830: "NETCONF",
    1433: "MSSQL",
    1883: "MQTT",
    3306: "MySQL / MariaDB",
    3389: "RDP",
    5060: "SIP (VoIP)",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP Alt",
    8080: "HTTP Proxy / Panel",
    8291: "MikroTik Winbox",
    8443: "HTTPS Panel / UniFi",
    8728: "MikroTik API",
    9100: "Impresora JetDirect",
    10050: "Zabbix Agent",
}

PROFILE_INFRA_PORTS = [22, 23, 53, 80, 161, 443, 445, 554, 631, 830, 3389, 5060, 5900, 8080, 8291, 8443, 9100]
PROFILE_COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 554, 631, 636,
    1433, 1883, 3306, 3389, 5060, 5432, 5900, 6379, 8000, 8080, 8291, 8443, 9100, 10050,
]

HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def parse_custom_ports(spec: str | None) -> list[int]:
    """Parsea listas y rangos de puertos como '22,80,443,8000-8010' (máx. 200 puertos)."""
    if not spec:
        return []
    ports: set[int] = set()
    for part in spec.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            pieces = token.split("-", 1)
            try:
                start = max(1, min(65535, int(pieces[0].strip())))
                end = max(1, min(65535, int(pieces[1].strip())))
                if start > end:
                    start, end = end, start
                for p in range(start, min(end + 1, start + 200)):
                    ports.add(p)
            except ValueError:
                continue
        else:
            try:
                p = int(token)
                if 1 <= p <= 65535:
                    ports.add(p)
            except ValueError:
                continue
        if len(ports) >= 200:
            break
    return sorted(ports)[:200]


async def _probe_tls_cert(ip: str, port: int, server_name: str, timeout: float) -> tuple[str | None, str | None, str | None]:
    """Obtiene CN/Subject, Emisor y fecha de expiración de un certificado TLS sin validar cadena."""
    def _sync_tls() -> tuple[str | None, str | None, str | None]:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_name) as ssock:
                der = ssock.getpeercert(binary_form=True)
                # Con CERT_NONE getpeercert() dict viene vacío; usamos decode por OpenSSL o getpeercert si valida
                cert = ssock.getpeercert()
                if cert:
                    subj = ", ".join(f"{k}={v}" for item in cert.get("subject", ()) for k, v in item)
                    iss = ", ".join(f"{k}={v}" for item in cert.get("issuer", ()) for k, v in item)
                    return subj or None, iss or None, cert.get("notAfter")
                if der:
                    return f"Certificado TLS presente ({len(der)} bytes DER)", None, None
        return None, None, None

    try:
        return await asyncio.wait_for(asyncio.to_thread(_sync_tls), timeout=timeout + 0.6)
    except Exception:
        return None, None, None


async def _grab_banner(ip: str, port: int, target_host: str, timeout: float) -> tuple[str | None, str | None]:
    """Captura banner inicial (SSH/FTP/SMTP/Telnet) o cabecera Server + <title> en puertos HTTP."""
    http_ports = {80, 8000, 8080, 8888, 631}
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        try:
            if port in http_ports:
                req = f"GET / HTTP/1.0\r\nHost: {target_host}\r\nUser-Agent: TheOtherSide/0.1\r\n\r\n".encode("ascii", errors="ignore")
                writer.write(req)
                await writer.drain()
                raw = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                text = raw.decode("utf-8", errors="replace")
                server_hdr = None
                for line in text.splitlines()[:25]:
                    if line.lower().startswith("server:"):
                        server_hdr = line.split(":", 1)[1].strip()
                        break
                title_m = HTML_TITLE_RE.search(text)
                title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:100] if title_m else None
                status_line = text.splitlines()[0].strip() if text.splitlines() else None
                banner = " · ".join(x for x in (status_line, f"Server: {server_hdr}" if server_hdr else None) if x)
                return banner[:160] if banner else None, title
            else:
                raw = await asyncio.wait_for(reader.read(256), timeout=min(timeout, 0.7))
                if raw:
                    clean = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in raw.decode("utf-8", errors="replace")).strip()
                    clean = re.sub(r"\s+", " ", clean)
                    return clean[:140] if clean else None, None
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except Exception:
        pass
    return None, None


async def scan_tcp_ports(req: PortScanRequest) -> PortScanResponse:
    """Escanea puertos TCP en paralelo y opcionalmente extrae banners de servicio y metadatos TLS."""
    clean_target = sanitize_target(req.target)
    t0 = time.perf_counter()
    resolved_ip = await resolve_host(clean_target)
    if not resolved_ip:
        return PortScanResponse(
            target=clean_target,
            warnings=[f"No se pudo resolver '{clean_target}' a una dirección IPv4."],
        )

    if req.profile == "custom":
        ports = parse_custom_ports(req.custom_ports)
        if not ports:
            return PortScanResponse(
                target=clean_target,
                resolved_ip=resolved_ip,
                warnings=["No se especificaron puertos válidos (ej. '22,80,443,8080-8090')."],
            )
    elif req.profile == "common":
        ports = PROFILE_COMMON_PORTS
    else:
        ports = PROFILE_INFRA_PORTS

    from the_other_side.services.addons import load_iana_ports_cache

    iana_ports = load_iana_ports_cache()
    sem = asyncio.Semaphore(48)

    async def _check_one(port: int) -> OpenPortInfo | None:
        async with sem:
            p_start = time.perf_counter()
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(resolved_ip, port), timeout=req.timeout_sec)
                rtt_ms = round((time.perf_counter() - p_start) * 1000.0, 2)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            except Exception:
                return None

            banner: str | None = None
            http_title: str | None = None
            tls_subj: str | None = None
            tls_iss: str | None = None
            tls_exp: str | None = None

            if req.grab_banners:
                if port in (443, 8443, 636):
                    tls_subj, tls_iss, tls_exp = await _probe_tls_cert(resolved_ip, port, clean_target, req.timeout_sec)
                else:
                    banner, http_title = await _grab_banner(resolved_ip, port, clean_target, req.timeout_sec)

            service_name = KNOWN_SERVICES.get(port) or iana_ports.get(port) or f"TCP/{port}"
            return OpenPortInfo(
                port=port,
                service=service_name,
                rtt_ms=rtt_ms,
                banner=banner,
                http_title=http_title,
                tls_subject=tls_subj,
                tls_issuer=tls_iss,
                tls_not_after=tls_exp,
            )

    hostname_task = asyncio.create_task(reverse_dns(resolved_ip))
    results = await asyncio.gather(*[_check_one(p) for p in ports])
    open_ports = sorted([r for r in results if r is not None], key=lambda x: x.port)
    hostname = await hostname_task

    return PortScanResponse(
        target=clean_target,
        resolved_ip=resolved_ip,
        hostname=hostname,
        scanned_count=len(ports),
        duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        open_ports=open_ports,
    )


# ---------------------------------------------------------------------------
# Consultas DNS UDP directas (RFC 1035) para comparar latencia entre servidores
# ---------------------------------------------------------------------------

def build_dns_a_query(hostname: str, tx_id: int) -> bytes:
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in hostname.strip(".").split(".") if lbl) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # Type A, Class IN
    return header + question


def parse_dns_a_response(packet: bytes, expected_tx_id: int) -> list[str]:
    if len(packet) < 12:
        return []
    tx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if tx_id != expected_tx_id:
        return []
    rcode = flags & 0x0F
    if rcode != 0:
        raise ValueError(f"DNS RCODE {rcode}")

    offset = 12
    # Saltar preguntas
    for _ in range(qdcount):
        while offset < len(packet) and packet[offset] != 0:
            if (packet[offset] & 0xC0) == 0xC0:
                offset += 2
                break
            offset += 1 + packet[offset]
        else:
            offset += 1
        offset += 4

    ips: list[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        if (packet[offset] & 0xC0) == 0xC0:
            offset += 2
        else:
            while offset < len(packet) and packet[offset] != 0:
                offset += 1 + packet[offset]
            offset += 1
        if offset + 10 > len(packet):
            break
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntoa(rdata))
    return ips


async def _query_dns_udp(server_ip: str, hostname: str, timeout: float = 2.0) -> DnsServerProbe:
    t0 = time.perf_counter()
    tx_id = random.randint(1, 0xFFFF)
    query = build_dns_a_query(hostname, tx_id)

    def _sync_udp() -> list[str]:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(query, (server_ip, 53))
            data, _ = s.recvfrom(1024)
            return parse_dns_a_response(data, tx_id)

    try:
        ips = await asyncio.to_thread(_sync_udp)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return DnsServerProbe(server=server_ip, success=bool(ips), latency_ms=ms, records=ips, error=None if ips else "Sin registros A")
    except Exception as exc:
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return DnsServerProbe(server=server_ip, success=False, latency_ms=ms, error=str(exc))


async def run_dns_check(req: DnsCheckRequest) -> DnsCheckResponse:
    """Compara tiempos y respuestas DNS entre el resolver del SO y servidores específicos (ej. 1.1.1.1, 8.8.8.8, DC interno)."""
    clean_host = sanitize_target(req.hostname)
    probes: list[DnsServerProbe] = []

    async def _one(srv: str) -> DnsServerProbe:
        srv_clean = srv.strip()
        if srv_clean.lower() == "system":
            t0 = time.perf_counter()
            try:
                loop = asyncio.get_running_loop()
                infos = await asyncio.wait_for(loop.getaddrinfo(clean_host, None, family=socket.AF_INET), timeout=2.5)
                ms = round((time.perf_counter() - t0) * 1000.0, 2)
                ips = sorted({str(info[4][0]) for info in infos})
                return DnsServerProbe(server="Sistema (OS)", success=True, latency_ms=ms, records=ips)
            except Exception as exc:
                ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return DnsServerProbe(server="Sistema (OS)", success=False, latency_ms=ms, error=str(exc))
        return await _query_dns_udp(srv_clean, clean_host)

    probes = list(await asyncio.gather(*[_one(s) for s in req.servers[:8] if s.strip()]))
    return DnsCheckResponse(hostname=clean_host, probes=probes)


# ---------------------------------------------------------------------------
# Wake-on-LAN (Magic Packet UDP)
# ---------------------------------------------------------------------------

def build_wol_magic_packet(mac: str) -> bytes:
    """Construye una trama Magic Packet (6 bytes 0xFF + 16 repeticiones de la MAC)."""
    norm_mac, _ = normalize_mac(mac)
    if not norm_mac:
        raise ValueError(f"Dirección MAC inválida para Wake-on-LAN: '{mac}'")
    mac_bytes = bytes(int(x, 16) for x in norm_mac.split(":"))
    return (b"\xff" * 6) + (mac_bytes * 16)


def send_wake_on_lan(req: WolRequest) -> WolResponse:
    norm_mac, _ = normalize_mac(req.mac)
    if not norm_mac:
        return WolResponse(
            success=False,
            mac=req.mac,
            broadcast_ip=req.broadcast_ip,
            port=req.port,
            message="Dirección MAC inválida. Usa formato AA:BB:CC:DD:EE:FF.",
        )

    packet = build_wol_magic_packet(norm_mac)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.sendto(packet, (req.broadcast_ip.strip(), req.port))
        return WolResponse(
            success=True,
            mac=norm_mac,
            broadcast_ip=req.broadcast_ip.strip(),
            port=req.port,
            message=f"Magic Packet Wake-on-LAN (102 bytes) enviado a {norm_mac} vía {req.broadcast_ip.strip()}:{req.port}.",
        )
    except Exception as exc:
        return WolResponse(
            success=False,
            mac=norm_mac,
            broadcast_ip=req.broadcast_ip.strip(),
            port=req.port,
            message=f"No se pudo enviar el paquete Wake-on-LAN: {exc}",
        )
